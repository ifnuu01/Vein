<script lang="ts">
  interface Props {
    standards?: readonly string[];
    testid?: string;
  }

  let { standards, testid = 'standard-badges' }: Props = $props();
</script>

{#if standards && standards.length > 0}
  <div data-testid={testid} class="flex flex-wrap items-center gap-1">
    {#each standards as tag, idx (`${idx}-${tag}`)}
      <span
        data-testid="standard-badge"
        class="code-font inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium leading-tight"
        style="background-color: color-mix(in srgb, var(--accent) 70%, transparent); border-color: var(--border); color: var(--foreground);"
      >
        {tag}
      </span>
    {/each}
  </div>
{/if}
