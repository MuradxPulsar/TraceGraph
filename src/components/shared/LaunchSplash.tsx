import { CaspCoreSplash } from "@/components/shared/CaspCoreSplash";

interface LaunchSplashProps {
  onComplete: () => void;
}

export function LaunchSplash({ onComplete }: LaunchSplashProps) {
  return <CaspCoreSplash onComplete={onComplete} />;
}
