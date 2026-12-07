// kiny's own icons: a 24 px grid, round 1.7 px lines and, where it helps,
// one filled dot, as in the logo.
import type { ReactNode, SVGProps } from 'react'

type Props = SVGProps<SVGSVGElement>
const dot = (x: number, y: number, r = 1.4) => <circle cx={x} cy={y} r={r} fill="currentColor" stroke="none" />
const icon = (d: string, extra?: ReactNode) => (props: Props) => (
  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>
    <path d={d} />
    {extra}
  </svg>
)

export const ActivityIcon = icon('M20 12a8 8 0 1 1-2.6-5.9M12 7.8V12l2.8 1.9', dot(19.2, 6.6))
export const PeopleIcon = icon('M9 11.2a3.4 3.4 0 1 0 0-6.8 3.4 3.4 0 0 0 0 6.8zM3 19.6c0-3.2 2.7-5.2 6-5.2s6 2 6 5.2M17.6 14.6c2 .6 3.4 2.3 3.4 4.6', dot(17.2, 9, 2))
export const ClustersIcon = icon('M6 4.5h12a2 2 0 0 1 2 2V9a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6.5a2 2 0 0 1 2-2zM6 13h12a2 2 0 0 1 2 2v2.5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V15a2 2 0 0 1 2-2zM12 7.8h4.5M12 16.3h4.5', <>{dot(7.6, 7.8)}{dot(7.6, 16.3)}</>)
export const ApprovalsIcon = icon('M19.5 11.5V17a2.5 2.5 0 0 1-2.5 2.5H7A2.5 2.5 0 0 1 4.5 17V7A2.5 2.5 0 0 1 7 4.5h7M8.5 11.5l3 3 7-8')
export const GroupsIcon = icon('M12 9.5a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 20a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 20a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM10.4 9.1l-2.8 5.3M13.6 9.1l2.8 5.3')
export const StatusIcon = icon('M3.5 12.5H7l2.5-7 4.5 13 2.5-6h1.5', dot(20, 12.5))
export const LogIcon = icon('M9.5 6.5h10M9.5 12h10M9.5 17.5h7', <>{dot(5.2, 6.5)}{dot(5.2, 12)}{dot(5.2, 17.5)}</>)
export const SearchIcon = icon('M10.8 17.6a6.8 6.8 0 1 0 0-13.6 6.8 6.8 0 0 0 0 13.6zM15.8 15.8 20 20')
export const CopyIcon = icon('M10 8.5h8a1.5 1.5 0 0 1 1.5 1.5v8a1.5 1.5 0 0 1-1.5 1.5h-8A1.5 1.5 0 0 1 8.5 18v-8A1.5 1.5 0 0 1 10 8.5zM5.5 15.5A1.5 1.5 0 0 1 4.5 14V6A1.5 1.5 0 0 1 6 4.5h8a1.5 1.5 0 0 1 1.5 1')
export const ExtendIcon = icon('M19.5 12.8A7.6 7.6 0 1 1 12 4.5M12 8.3v4l2.5 1.7M18 3.5v5M15.5 6h5')
export const HandOverIcon = icon('M4 8.5h13.5M14 5l3.5 3.5L14 12M20 15.5H6.5M10 12l-3.5 3.5L10 19')
export const GiveBackIcon = icon('M8.5 5 4.5 9l4 4M4.5 9H14a5 5 0 0 1 0 10H9')
export const MoreIcon = icon('', <>{dot(6, 12, 1.5)}{dot(12, 12, 1.5)}{dot(18, 12, 1.5)}</>)
export const MenuIcon = icon('M4.5 7h15M4.5 12h15M4.5 17h9', dot(18.4, 17))
export const LogoutIcon = icon('M10 4.5H6.5a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2H10M15 8l4.5 4-4.5 4M19 12H9.5')
export const GlobeIcon = icon('M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM4.3 12h15.4M12 4c2.4 2.3 3.4 5 3.4 8s-1 5.7-3.4 8c-2.4-2.3-3.4-5-3.4-8s1-5.7 3.4-8z')
export const BellIcon = icon('M6.5 16.5V11a5.5 5.5 0 0 1 11 0v5.5l1.5 1.5H5zM10.5 20.5h3')
export const ThemeIcon = icon('M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16z', <path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor" stroke="none" />)
export const TerminalIcon = icon('M6 5h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM8 9.5l2.7 2.5L8 14.5M13 15h3.5')
export const RefreshIcon = icon('M19.5 11.5A7.6 7.6 0 0 0 5.6 8M4.5 12.5A7.6 7.6 0 0 0 18.4 16M5.3 4v4.3h4.3M18.7 20v-4.3h-4.3')
export const KeyIcon = icon('M9 18.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zM12.2 10.8 19 4M16 7l2.8 2.8', dot(9, 14))
export const LinkIcon = icon('M10 14a4 4 0 0 0 6 .4l2.6-2.6a4 4 0 0 0-5.7-5.7L11.8 7.2M14 10a4 4 0 0 0-6-.4l-2.6 2.6a4 4 0 0 0 5.7 5.7l1.1-1.1')
export const CheckIcon = icon('M5.5 12.5 10 17l8.5-9.5')
export const XIcon = icon('M6.5 6.5l11 11M17.5 6.5l-11 11')
export const ChevronDownIcon = icon('M7 10l5 5 5-5')
export const ChevronUpIcon = icon('M7 14l5-5 5 5')
export const ChevronLeftIcon = icon('M14 7l-5 5 5 5')
export const ChevronRightIcon = icon('M10 7l5 5-5 5')
export const PanelLeftIcon = icon('M6 5h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM9.5 5v14')

export function Logo(props: Props) {
  return (
    <svg viewBox="0 0 32 32" width="32" height="32" aria-hidden="true" {...props}>
      <rect width="32" height="32" rx="8" className="fill-brand" />
      <path d="M10.5 7.5v17M20 13.2l-9.5 6M14.8 16.6l6.2 7.9" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="22.6" cy="9.6" r="2.9" className="fill-brand-dot" />
    </svg>
  )
}
