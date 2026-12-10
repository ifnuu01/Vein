<script lang="ts">
  /**
   * H3 stub. Docked Connection Waterfall (`model` from C2) with the Step Play transport in its
   * header (Prev, Play/Pause, Next, 1x/2x, Stop, `Step X/N` caption).
   *
   * Smart auto-close (AC#7): the panel remembers whether Step Play opened it. Stop, Esc or toggling
   * Step Play again close it only in that case; a panel the user opened stays open.
   */
  import type { PlayFrame, WaterfallModel, WaterfallTick } from '../../waterfall/model';

  interface Props {
    model: WaterfallModel | null;
    frames: PlayFrame[];
    /** Recording in progress (U10): Step Play disabled. */
    disabled?: boolean;
    /** Tick clicked: the view selects the related SQL/table node. */
    onSelectTick: (tick: WaterfallTick) => void;
    /** Active frame changed (`null` = playback stopped). */
    onFrame: (frame: PlayFrame | null) => void;
  }

  const props: Props = $props();
  /** Stub: the package fills this in. */
  export const contract = (): Props => props;
</script>

<div data-testid="waterfall-dock"></div>
