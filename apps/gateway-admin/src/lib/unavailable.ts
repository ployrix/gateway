import type { GatewayStatus, LeftOutPart } from './types';

/** How many left-out parts the banner names before "and N more". */
export const NAMED_PARTS = 3;

export interface UnavailableNotice {
  /** Parts not served (the gateway's total, which can exceed the ones it lists). */
  count: number;
  text: string;
  /** The first few parts by name, and how many more there are. */
  named: string[];
  more: number;
  /** Whether this account may remove them (`config_write`). */
  canRemove: boolean;
}

/**
 * The banner for a gateway that serves its configuration without the parts this build
 * has no module for, or that would trust nearly every peer as a proxy. Null when everything stored is served (or nothing is known).
 */
export function unavailableNotice(status: Pick<GatewayStatus, 'left_out' | 'left_out_total'> | null, canWrite: boolean): UnavailableNotice | null {
  const listed = status?.left_out ?? [];
  const count = Math.max(status?.left_out_total ?? 0, listed.length);
  if (count === 0) return null;
  const named = listed.slice(0, NAMED_PARTS).map((p) => p.what || p.path);
  const one = count === 1;
  return {
    count,
    text: `${count} ${one ? 'part' : 'parts'} of the stored configuration ${one ? 'is' : 'are'} not served: this build has no AI gateway, or the trusted proxies trust nearly every peer (that listener trusts none). Routes that need the AI gateway answer 503, and every configuration change is refused until ${one ? 'it is' : 'they are'} removed.`,
    named,
    more: count - named.length,
    canRemove: canWrite,
  };
}

/** `Removed 2 unavailable parts (configuration version 9).` */
export function removedText(removed: readonly LeftOutPart[], version: number): string {
  return `Removed ${removed.length} unavailable ${removed.length === 1 ? 'part' : 'parts'} (configuration version ${version}).`;
}

/**
 * What happens to the routes whose action needs the missing module: they are not deleted
 * (their requests would go to another route) but answer 503. Empty when there are none.
 */
export function answering503Text(routes: readonly string[]): string {
  if (routes.length === 0) return '';
  const named = routes.map((r) => `'${r}'`).join(', ');
  return routes.length === 1
    ? `Route ${named} will answer 503; delete it yourself if you want its requests to go to another route.`
    : `Routes ${named} will answer 503; delete them yourself if you want their requests to go to another route.`;
}
