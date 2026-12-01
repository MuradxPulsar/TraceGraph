import type { Config } from "tailwindcss";
import tailwindcssAnimate from "tailwindcss-animate";

const config: Config = {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0B0D12",
        surface: "#12151C",
        "surface-elevated": "#171B24",
        border: "#1E2330",
        "text-primary": "#E6E8EE",
        "text-muted": "#8A91A3",
        accent: {
          DEFAULT: "#7C5CFF",
          hover: "#8E72FF",
          foreground: "#FFFFFF",
        },
        tamper: "#FF4D5E",
        amber: "#FFB020",
        verified: "#2ECC8F",
        info: "#35C7E8",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Consolas", "monospace"],
      },
      borderRadius: {
        lg: "10px",
        md: "8px",
        sm: "6px",
      },
      boxShadow: {
        "glow-violet": "0 0 18px rgba(124, 92, 255, 0.28)",
        "glow-tamper": "0 0 18px rgba(255, 77, 94, 0.32)",
      },
      transitionDuration: {
        ui: "180ms",
      },
    },
  },
  plugins: [tailwindcssAnimate],
};

export default config;
