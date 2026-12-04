import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react";

export interface CaspCoreSplashProps {
  /** Total intro duration before the exit fade begins (ms). Default: 3000ms. */
  durationMs?: number;
  /** Exit fade-out duration into the main app (ms). Default: 450ms. */
  fadeOutMs?: number;
  /** Pure background color. Default: #000000. */
  backgroundColor?: string;
  /** Path to the verbatim CaspCore logo image asset. */
  logoSrc?: string;
  /** Rendered width of the logo in pixels. Default: 340. */
  logoWidth?: number;
  /** Allow click or Escape to skip early. Default: true. */
  skippable?: boolean;
  /** Called once the splash completes or is skipped. */
  onComplete: () => void;
}

/**
 * Reusable, zero-dependency, 60fps CaspCore launch splash component.
 * Preserves the exact provided logo image untouched while applying restrained,
 * GPU-composited opacity/transform transitions on a pure black canvas.
 */
export function CaspCoreSplash({
  durationMs = 3000,
  fadeOutMs = 450,
  backgroundColor = "#000000",
  logoSrc = "/brand/caspcore-logo.svg",
  logoWidth = 360,
  skippable = true,
  onComplete,
}: CaspCoreSplashProps) {
  const [exiting, setExiting] = useState(false);
  const finishedRef = useRef(false);

  const dismiss = useCallback(() => {
    if (finishedRef.current) return;
    finishedRef.current = true;
    onComplete();
  }, [onComplete]);

  useEffect(() => {
    const fadeTimer = window.setTimeout(() => setExiting(true), durationMs);
    const doneTimer = window.setTimeout(() => dismiss(), durationMs + fadeOutMs);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (skippable && event.key === "Escape") {
        dismiss();
      }
    };
    if (skippable) {
      window.addEventListener("keydown", handleKeyDown);
    }

    return () => {
      window.clearTimeout(fadeTimer);
      window.clearTimeout(doneTimer);
      if (skippable) {
        window.removeEventListener("keydown", handleKeyDown);
      }
    };
  }, [durationMs, fadeOutMs, skippable, dismiss]);

  const cssVars = {
    "--cc-duration": `${durationMs}ms`,
  } as CSSProperties;

  return (
    <div
      role="dialog"
      aria-label="CaspCore Launch Splash"
      data-testid="launch-splash"
      onClick={skippable ? dismiss : undefined}
      style={{
        backgroundColor,
        opacity: exiting ? 0 : 1,
        transition: `opacity ${fadeOutMs}ms ease-in-out`,
        ...cssVars,
      }}
      className="fixed inset-0 z-[9999] flex select-none items-center justify-center overflow-hidden"
    >
      <style>{`
        /* 0.00s - 0.50s (0% - 16.7%): pure black silence
           0.50s - 1.45s (16.7% - 48.3%): diamond fades in + subtle 2.5% scale
           2.50s - 3.00s (83.3% - 100%): completely still */
        @keyframes cc-emblem-in {
          0%, 16.7% {
            opacity: 0;
            transform: scale(0.975);
          }
          48.3%, 100% {
            opacity: 1;
            transform: scale(1);
          }
        }

        /* Barely perceptible Caspian water-surface shimmer beneath the diamond */
        @keyframes cc-caspian-shimmer {
          0%, 18% {
            opacity: 0;
            transform: scaleX(0.92);
          }
          42% {
            opacity: 0.14;
            transform: scaleX(1.02);
          }
          64%, 100% {
            opacity: 0;
            transform: scaleX(1.06);
          }
        }

        /* 1.15s - 1.85s (38.3% - 61.7%): restrained single #1C67AA core glow */
        @keyframes cc-core-glow {
          0%, 38.3% {
            opacity: 0;
            transform: translate(-50%, -50%) scale(0.92);
          }
          50% {
            opacity: 0.28;
            transform: translate(-50%, -50%) scale(1.02);
          }
          63%, 100% {
            opacity: 0;
            transform: translate(-50%, -50%) scale(1);
          }
        }

        /* 1.30s - 2.00s (43.3% - 66.7%): CaspCore wordmark rises a few px & fades in */
        @keyframes cc-wordmark-in {
          0%, 43.3% {
            opacity: 0;
            transform: translateY(6px);
          }
          66.7%, 100% {
            opacity: 1;
            transform: translateY(0);
          }
        }

        /* 1.85s - 2.45s (61.7% - 81.7%): single subtle left-to-right light pass */
        @keyframes cc-sheen-pass {
          0%, 61.7% {
            opacity: 0;
            transform: translateX(-115%);
          }
          68% {
            opacity: 1;
          }
          78% {
            opacity: 1;
          }
          81.7%, 100% {
            opacity: 0;
            transform: translateX(115%);
          }
        }

        .cc-emblem-layer {
          animation: cc-emblem-in var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-caspian-layer {
          animation: cc-caspian-shimmer var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-core-layer {
          animation: cc-core-glow var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-wordmark-layer {
          animation: cc-wordmark-in var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-sheen-layer {
          animation: cc-sheen-pass var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }

        @media (prefers-reduced-motion: reduce) {
          .cc-emblem-layer,
          .cc-wordmark-layer {
            animation: none !important;
            opacity: 1 !important;
            transform: none !important;
          }
          .cc-caspian-layer,
          .cc-core-layer,
          .cc-sheen-layer {
            animation: none !important;
            opacity: 0 !important;
          }
        }
      `}</style>

      <div
        className="relative max-w-[78vw]"
        style={{
          width: `${logoWidth}px`,
          aspectRatio: "840 / 280",
        }}
      >
        {/* Subtle Caspian water-surface reflection line beneath the diamond (barely perceptible) */}
        <div
          aria-hidden="true"
          className="cc-caspian-layer pointer-events-none absolute"
          style={{
            left: "4%",
            width: "25%",
            bottom: "-6%",
            height: "14%",
            background:
              "radial-gradient(ellipse at center, rgba(28, 103, 170, 0.45) 0%, rgba(28, 103, 170, 0.12) 48%, rgba(0, 0, 0, 0) 75%)",
            filter: "blur(3px)",
          }}
        />

        {/* Restrained single #1C67AA illumination behind center core (never exceeds logo's blue) */}
        <div
          aria-hidden="true"
          className="cc-core-layer pointer-events-none absolute"
          style={{
            left: "16.43%",
            top: "50%",
            width: "20%",
            height: "58%",
            background:
              "radial-gradient(circle, rgba(28, 103, 170, 0.65) 0%, rgba(28, 103, 170, 0.18) 42%, rgba(0, 0, 0, 0) 72%)",
          }}
        />

        {/* 1. Verbatim Diamond Emblem (left 33% of official SVG, never redrawn or altered) */}
        <img
          src={logoSrc}
          alt=""
          aria-hidden="true"
          draggable={false}
          className="cc-emblem-layer pointer-events-none absolute inset-0 h-full w-full object-contain"
          style={{
            clipPath: "inset(0 67% 0 0)",
            transformOrigin: "16.43% 50%",
          }}
        />

        {/* 2. Verbatim "CaspCore" Wordmark (right 67% of official SVG, untouched) */}
        <img
          src={logoSrc}
          alt="CaspCore"
          draggable={false}
          className="cc-wordmark-layer pointer-events-none absolute inset-0 h-full w-full object-contain"
          style={{
            clipPath: "inset(0 0 0 33%)",
          }}
        />

        {/* 3. Single, low-opacity diagonal light sheen masked strictly to the logo silhouette */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 overflow-hidden"
          style={{
            WebkitMaskImage: `url(${logoSrc})`,
            maskImage: `url(${logoSrc})`,
            WebkitMaskRepeat: "no-repeat",
            maskRepeat: "no-repeat",
            WebkitMaskSize: "contain",
            maskSize: "contain",
            WebkitMaskPosition: "center",
            maskPosition: "center",
          }}
        >
          <div
            className="cc-sheen-layer h-full w-full"
            style={{
              background:
                "linear-gradient(108deg, rgba(255,255,255,0) 40%, rgba(255,255,255,0.14) 50%, rgba(255,255,255,0) 60%)",
            }}
          />
        </div>
      </div>
    </div>
  );
}
