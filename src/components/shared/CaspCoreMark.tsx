interface CaspCoreMarkProps {
  size?: number;
  className?: string;
}

export function CaspCoreMark({ size = 26, className = "" }: CaspCoreMarkProps) {
  return (
    <img
      src="/brand/mark-color.svg"
      width={size}
      height={size}
      alt="CaspCore Logo"
      aria-label="CaspCore Logo"
      draggable={false}
      className={`shrink-0 select-none ${className}`.trim()}
    />
  );
}
