//! Zero-buffering streaming [`http_body::Body`] wrappers used to inspect request
//! and response bodies on the fly while forwarding original wire frames untouched.

use crate::capture::{BodyCapture, CapturedBody};
use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use pin_project_lite::pin_project;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

/// Shared slot holding either an in-progress request [`BodyCapture`] or its finalized [`CapturedBody`].
#[derive(Clone)]
pub struct RequestCaptureSlot {
    inner: Arc<Mutex<RequestCaptureState>>,
}

enum RequestCaptureState {
    Active(BodyCapture),
    Finished(Box<CapturedBody>),
}

impl RequestCaptureSlot {
    #[must_use]
    pub fn new(capture: BodyCapture) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RequestCaptureState::Active(capture))),
        }
    }

    pub fn feed(&self, chunk: &[u8]) {
        if let Ok(mut guard) = self.inner.lock()
            && let RequestCaptureState::Active(capture) = &mut *guard
        {
            capture.feed(chunk);
        }
    }

    /// Finalizes the capture if not yet finalized and returns a clone of the result.
    #[must_use]
    pub fn finalize(&self) -> CapturedBody {
        let Ok(mut guard) = self.inner.lock() else {
            return CapturedBody {
                preview: None,
                meta: Default::default(),
            };
        };

        let placeholder = RequestCaptureState::Finished(Box::new(CapturedBody {
            preview: None,
            meta: Default::default(),
        }));
        let prev = std::mem::replace(&mut *guard, placeholder);
        let finished = match prev {
            RequestCaptureState::Active(capture) => Box::new(capture.finish()),
            RequestCaptureState::Finished(body) => body,
        };
        let cloned = (*finished).clone();
        *guard = RequestCaptureState::Finished(finished);
        cloned
    }
}

/// Callback invoked once when a response body finishes streaming (or is dropped).
pub type FinishCallback = Box<dyn FnOnce(CapturedBody) + Send + 'static>;

pin_project! {
    /// Streaming request body wrapper that taps each frame into [`RequestCaptureSlot`]
    /// without buffering the payload.
    pub struct TapRequestBody<B> {
        #[pin]
        inner: B,
        slot: Option<RequestCaptureSlot>,
    }

    impl<B> PinnedDrop for TapRequestBody<B> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if let Some(slot) = this.slot.take() {
                let _ = slot.finalize();
            }
        }
    }
}

impl<B> TapRequestBody<B> {
    #[must_use]
    pub fn new(inner: B, slot: RequestCaptureSlot) -> Self {
        Self {
            inner,
            slot: Some(slot),
        }
    }
}

impl<B> Body for TapRequestBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(slot) = this.slot.as_ref()
                {
                    slot.feed(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                if let Some(slot) = this.slot.take() {
                    let _ = slot.finalize();
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let Some(slot) = this.slot.take() {
                    let _ = slot.finalize();
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Streaming response body wrapper that inspects chunks on the fly and invokes
    /// `on_finish` exactly once when the stream ends or is dropped.
    pub struct TapResponseBody<B> {
        #[pin]
        inner: B,
        capture: Option<BodyCapture>,
        on_finish: Option<FinishCallback>,
    }

    impl<B> PinnedDrop for TapResponseBody<B> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if let (Some(capture), Some(on_finish)) = (this.capture.take(), this.on_finish.take()) {
                on_finish(capture.finish());
            }
        }
    }
}

impl<B> TapResponseBody<B> {
    #[must_use]
    pub fn new(inner: B, capture: BodyCapture, on_finish: FinishCallback) -> Self {
        Self {
            inner,
            capture: Some(capture),
            on_finish: Some(on_finish),
        }
    }
}

impl<B> Body for TapResponseBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(capture) = this.capture.as_mut()
                {
                    capture.feed(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                if let (Some(capture), Some(on_finish)) =
                    (this.capture.take(), this.on_finish.take())
                {
                    on_finish(capture.finish());
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let (Some(capture), Some(on_finish)) =
                    (this.capture.take(), this.on_finish.take())
                {
                    on_finish(capture.finish());
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Unified response body returned by the HTTP reverse proxy.
    #[project = ProxyBodyProj]
    pub enum ProxyBody {
        /// Small in-memory response (e.g. 502 Bad Gateway page or empty WebSocket 101 body).
        Full {
            #[pin]
            inner: Full<Bytes>,
        },
        /// Pass-through streaming upstream body without inspection (noise-filtered requests).
        Passthrough {
            #[pin]
            inner: hyper::body::Incoming,
        },
        /// Streaming upstream body tapped for metadata scanning and 64 KB preview capture.
        Inspected {
            #[pin]
            inner: TapResponseBody<hyper::body::Incoming>,
        },
    }
}

impl ProxyBody {
    #[must_use]
    pub fn full(bytes: impl Into<Bytes>) -> Self {
        Self::Full {
            inner: Full::new(bytes.into()),
        }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self::Full {
            inner: Full::new(Bytes::new()),
        }
    }

    #[must_use]
    pub fn passthrough(inner: hyper::body::Incoming) -> Self {
        Self::Passthrough { inner }
    }

    #[must_use]
    pub fn inspected(
        inner: hyper::body::Incoming,
        capture: BodyCapture,
        on_finish: FinishCallback,
    ) -> Self {
        Self::Inspected {
            inner: TapResponseBody::new(inner, capture, on_finish),
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.project() {
            ProxyBodyProj::Full { inner } => inner.poll_frame(cx).map(|opt| {
                opt.map(|res| match res {
                    Ok(frame) => Ok(frame),
                    Err(never) => match never {},
                })
            }),
            ProxyBodyProj::Passthrough { inner } => inner.poll_frame(cx),
            ProxyBodyProj::Inspected { inner } => inner.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full { inner } => inner.is_end_stream(),
            Self::Passthrough { inner } => inner.is_end_stream(),
            Self::Inspected { inner } => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full { inner } => inner.size_hint(),
            Self::Passthrough { inner } => inner.size_hint(),
            Self::Inspected { inner } => inner.size_hint(),
        }
    }
}
