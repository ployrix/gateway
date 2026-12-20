import { readTheme } from './theme';

/** Shared UI state: the breadcrumb trail (set by PageHeader) and the theme choice. */
export const ui = $state<{ crumbs: { label: string; href?: string }[]; theme: ReturnType<typeof readTheme> }>({
  crumbs: [],
  theme: readTheme(),
});
