export function AegisthraLogo({
  size = 34,
  showText = true,
  subtitle = 'Zero-Trust AI Gateway',
}: {
  size?: number
  showText?: boolean
  subtitle?: string
}) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 36 36"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        {/* Outer Royal Amethyst Shield */}
        <path
          d="M18 2.5L31 7.6V17.4C31 25.1 25.45 31.35 18 33.5C10.55 31.35 5 25.1 5 17.4V7.6L18 2.5Z"
          fill="#6D28D9"
        />
        {/* Inner Perimeter Frame */}
        <path
          d="M18 5.2L28.5 9.3V17.3C28.5 23.6 24.05 28.7 18 30.65C11.95 28.7 7.5 23.6 7.5 17.3V9.3L18 5.2Z"
          stroke="#DDD6FE"
          strokeOpacity="0.65"
          strokeWidth="1.2"
        />
        {/* Stylized 'A' Security Arch */}
        <path
          d="M12.2 24.2L18 10.4L23.8 24.2"
          stroke="#FFFFFF"
          strokeWidth="2.35"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        {/* Gate Verification Crossbar */}
        <path
          d="M14.3 20.1H21.7"
          stroke="#A7F3D0"
          strokeWidth="2.2"
          strokeLinecap="round"
        />
        {/* Apex Node */}
        <circle cx="18" cy="10.4" r="1.7" fill="#FAF9FC" />
      </svg>

      {showText && (
        <span className="text-left leading-tight">
          <span className="block text-sm font-bold tracking-tight text-[#1E1538]">Aegisthra</span>
          {subtitle && (
            <span className="block text-[10px] font-medium text-[#5B4F78]">{subtitle}</span>
          )}
        </span>
      )}
    </span>
  )
}
