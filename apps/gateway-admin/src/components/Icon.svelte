<script lang="ts" module>
  // Lucide icons (ISC), imported one by one so only these ship.
  import {
    ArrowDown, ArrowUp, ChartLine, Check, ChevronDown, ChevronRight, CircleAlert, CircleCheck, Clock, Copy, Download, Eye, EyeOff, FileCode, HardDrive, Inbox, Info,
    Blocks, Boxes, KeyRound, Server, Sparkles, Tag, Wallet, ChevronUp, LayoutGrid, Lock, LogOut, Mail, Menu, Monitor, Moon, PanelLeft, Plus, RefreshCw, Search, ShieldCheck, SlidersHorizontal, Sun,
    Stethoscope, Trash2, User, Users, Waypoints, X, Route, Plug, History, Database, Activity, Undo2, Globe, type IconNode,
  } from 'lucide';

  const NODES = {
    doctor: Stethoscope,
    overview: LayoutGrid,
    traffic: Waypoints,
    config: FileCode,
    security: ShieldCheck,
    settings: SlidersHorizontal,
    backups: HardDrive,
    users: Users,
    key: KeyRound,
    mail: Mail,
    clock: Clock,
    'arrow-up': ArrowUp,
    'arrow-down': ArrowDown,
    tick: Check,
    check: CircleCheck,
    sun: Sun,
    moon: Moon,
    monitor: Monitor,
    menu: Menu,
    close: X,
    chevron: ChevronDown,
    logout: LogOut,
    alert: CircleAlert,
    info: Info,
    inbox: Inbox,
    search: Search,
    eye: Eye,
    'eye-off': EyeOff,
    sidebar: PanelLeft,
    lock: Lock,
    refresh: RefreshCw,
    plus: Plus,
    download: Download,
    user: User,
    trash: Trash2,
    copy: Copy,
    modules: Blocks,
    chart: ChartLine,
    sparkles: Sparkles,
    server: Server,
    boxes: Boxes,
    tag: Tag,
    wallet: Wallet,
    'chevron-up': ChevronUp,
    'chevron-right': ChevronRight,
    route: Route,
    plug: Plug,
    history: History,
    database: Database,
    activity: Activity,
    undo: Undo2,
    globe: Globe,
  } satisfies Record<string, IconNode>;

  export type IconName = keyof typeof NODES;

  const esc = (v: string) => v.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  // Rendered once per name: the markup is the static Lucide data above.
  const MARKUP: Partial<Record<IconName, string>> = {};
  function markup(name: IconName): string {
    return (MARKUP[name] ??= (NODES[name] as IconNode)
      .map(([tag, attrs]) => `<${tag} ${Object.entries(attrs).map(([k, v]) => `${k}="${esc(String(v))}"`).join(' ')}/>`)
      .join(''));
  }
</script>

<script lang="ts">
  let { name, class: cls = '' }: { name: IconName; class?: string } = $props();
  // 16px unless the caller sets a size, so a colour-only class never leaves the icon unsized.
  const sized = $derived(/(^|\s)size-/.test(cls) ? cls : `size-4 ${cls}`);
</script>

<svg viewBox="0 0 24 24" class="shrink-0 {sized}" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"
  stroke-linejoin="round" aria-hidden="true">
  <!-- eslint-disable-next-line svelte/no-at-html-tags -- static Lucide data, escaped above -->
  {@html markup(name)}
</svg>
