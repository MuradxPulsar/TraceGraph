interface CaspCoreMarkProps {
  size?: number;
  className?: string;
}

export function CaspCoreMark({ size = 26, className = "" }: CaspCoreMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="CaspCore Logo"
    >
      <path
        d="M32 6L6 32L32 58L44 46L38 40L32 46L18 32L32 18L38 24L44 18L32 6Z"
        fill="#FFFFFF"
      />
      <path
        d="M40 14L22 32L40 50L54 36L48 30L40 38L34 32L40 26L48 34L54 28L40 14Z"
        fill="#6B7280"
        fillOpacity="0.9"
      />
      <rect
        x="27.5"
        y="27.5"
        width="9"
        height="9"
        transform="rotate(45 32 32)"
        fill="#2388F5"
      />
    </svg>
  );
}
