/** A small set of line icons drawn here, so that no icon package is needed. They are decorative: text always says the same. */
const PATHS = {
  shield: 'M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6l7-3z M9 12l2.2 2.2L15.2 10',
  alert: 'M12 4l9 16H3L12 4z M12 10v4 M12 17v.01',
  graph: 'M6 8a2.5 2.5 0 100-5 2.5 2.5 0 000 5z M18 10.5a2.5 2.5 0 100-5 2.5 2.5 0 000 5z M9 21a2.5 2.5 0 100-5 2.5 2.5 0 000 5z M8.4 6l7.2 1.5 M6.5 8l2 8 M16.5 10l-5.8 6.7',
  approve: 'M9 4H6a1 1 0 00-1 1v15a1 1 0 001 1h12a1 1 0 001-1V5a1 1 0 00-1-1h-3 M9 3h6v3H9z M9 14l2 2 4-4.5',
  pulse: 'M3 12h4l3-8 4 16 3-8h4',
  log: 'M6 3h9l4 4v14H6z M9 9h5 M9 13h7 M9 17h7',
  chart: 'M4 4v16h16 M8 16v-4 M12 16V8 M16 16v-6',
  user: 'M12 11a4 4 0 100-8 4 4 0 000 8z M4 21c.7-4 4-6 8-6s7.3 2 8 6',
  check: 'M5 12.5l4.5 4.5L19 7.5',
  cross: 'M6 6l12 12 M18 6L6 18',
  minus: 'M6 12h12',
  clock: 'M12 21a9 9 0 100-18 9 9 0 000 18z M12 7v5l3.5 2',
  search: 'M11 18a7 7 0 100-14 7 7 0 000 14z M16 16l5 5',
  block: 'M12 21a9 9 0 100-18 9 9 0 000 18z M5.7 5.7l12.6 12.6',
  host: 'M4 4h16v12H4z M9 20h6 M12 16v4',
  ticket: 'M4 7h16v3.5a1.5 1.5 0 000 3V17H4v-3.5a1.5 1.5 0 000-3z M14 7v10',
  link: 'M10 14a4 4 0 006 .4l3-3a4 4 0 00-5.7-5.7l-1 1 M14 10a4 4 0 00-6-.4l-3 3a4 4 0 005.7 5.7l1-1',
  book: 'M5 4h11a3 3 0 013 3v13H8a3 3 0 01-3-3z M5 17a3 3 0 013-3h11',
  question: 'M12 21a9 9 0 100-18 9 9 0 000 18z M9.5 9.5a2.5 2.5 0 114 2c-.9.7-1.5 1.2-1.5 2.2 M12 16.8v.01',
  inbox: 'M4 13l3-8h10l3 8v6H4z M4 13h5l1 2h4l1-2h5',
  back: 'M19 12H5 M11 6l-6 6 6 6',
  exit: 'M14 4H5v16h9 M10 12h11 M17 8l4 4-4 4',
} as const
export type IconName = keyof typeof PATHS

export const Icon = ({ name, size = 18 }: { name: IconName; size?: number }) => (
  <svg className="icon" viewBox="0 0 24 24" width={size} height={size} aria-hidden focusable="false"><path d={PATHS[name]} /></svg>
)
