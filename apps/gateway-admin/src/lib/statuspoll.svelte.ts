import { api } from './api';
import type { GatewayStatus } from './types';

/**
 * The running gateway's status for a page that shows it beside configuration (route and
 * upstream health). Polls while the page is visible; on failure keeps the last answer.
 * Use from an effect: `$effect(() => poll.start())`.
 */
export class StatusPoll {
  current = $state.raw<GatewayStatus | null>(null);
  constructor(private ms = 10_000) {}
  start(): () => void {
    const tick = () =>
      api.gatewayStatus().then(
        (s) => (this.current = s),
        () => {
          // Kept as it was: the Overview reports an unreachable gateway.
        },
      );
    void tick();
    const t = setInterval(() => {
      if (!document.hidden) void tick();
    }, this.ms);
    return () => clearInterval(t);
  }
}
