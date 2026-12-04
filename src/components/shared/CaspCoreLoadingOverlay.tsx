import { useEffect, useRef, useState, type ReactNode } from "react";
import * as THREE from "three";

interface CaspCoreLoadingOverlayProps {
  visible: boolean;
  label?: string;
  sublabel?: string;
  progress?: number;
  action?: ReactNode;
}

const WHITE_POLYS: [number, number][][] = [
  [
    [-116, -72],
    [-80, -72],
    [-80, -48],
    [-92, -48],
    [-92, 48],
    [-80, 48],
    [-80, 72],
    [-116, 72],
  ],
  [
    [-40, -72],
    [28, -72],
    [28, -62],
    [14, -48],
    [-40, -48],
  ],
  [
    [-72, 80],
    [-48, 80],
    [-48, 92],
    [48, 92],
    [48, -14],
    [62, -28],
    [72, -28],
    [72, 116],
    [-72, 116],
  ],
];

const GRAY_POLYS: [number, number][][] = [
  [
    [-72, -116],
    [28, -116],
    [28, -80],
    [4, -80],
    [4, -92],
    [-48, -92],
    [-48, 48],
    [40, 48],
    [40, 72],
    [-72, 72],
  ],
  [
    [80, -28],
    [116, -28],
    [116, 72],
    [80, 72],
    [80, 48],
    [92, 48],
    [92, -4],
    [80, -4],
  ],
];

const CORE_POLYS: [number, number][][] = [
  [
    [-28, -28],
    [28, -28],
    [28, 28],
    [-28, 28],
  ],
];

function svgPolyToShape(pts: [number, number][], scale: number): THREE.Shape {
  const sh = new THREE.Shape();
  pts.forEach(([x, y], idx) => {
    const px = x * scale;
    const py = -y * scale;
    if (idx === 0) sh.moveTo(px, py);
    else sh.lineTo(px, py);
  });
  sh.closePath();
  return sh;
}

export function CaspCoreLoadingOverlay({
  visible,
  label = "Yüklənir...",
  sublabel,
  progress,
  action,
}: CaspCoreLoadingOverlayProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [webglFailed, setWebglFailed] = useState(false);

  useEffect(() => {
    if (!visible) return;
    const canvas = canvasRef.current;
    if (!canvas) return;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    } catch {
      setWebglFailed(true);
      return;
    }

    const size = 168;
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(34, 1, 0.1, 40);
    camera.position.set(0, 0, 7.6);

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 3));
    renderer.setSize(size, size, false);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.1;

    scene.add(new THREE.AmbientLight(0xffffff, 0.82));
    const keyLight = new THREE.DirectionalLight(0xffffff, 1.32);
    keyLight.position.set(4, 6, 7);
    scene.add(keyLight);
    const rimLight = new THREE.DirectionalLight(0x94a3b8, 0.5);
    rimLight.position.set(-5, -3, 4);
    scene.add(rimLight);
    const backRim = new THREE.DirectionalLight(0x2e82d1, 0.35);
    backRim.position.set(0, -5, -5);
    scene.add(backRim);

    const logoGroup = new THREE.Group();
    const markGroup = new THREE.Group();
    const scale = 0.011;
    markGroup.rotation.z = -Math.PI / 4;
    markGroup.position.x = 14 * scale;

    const geometries: THREE.BufferGeometry[] = [];
    const extrudeOpts: THREE.ExtrudeGeometryOptions = {
      depth: 0.25,
      bevelEnabled: true,
      bevelThickness: 0.019,
      bevelSize: 0.013,
      bevelSegments: 4,
    };

    const whiteMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      emissive: 0x11161f,
      emissiveIntensity: 0.1,
      roughness: 0.28,
      metalness: 0.06,
    });
    const grayMat = new THREE.MeshStandardMaterial({
      color: 0x56585a,
      emissive: 0x090b0e,
      emissiveIntensity: 0.06,
      roughness: 0.42,
      metalness: 0.16,
    });
    const coreMat = new THREE.MeshStandardMaterial({
      color: 0x1c67aa,
      emissive: 0x104578,
      emissiveIntensity: 0.38,
      roughness: 0.22,
      metalness: 0.16,
    });

    const addPart = (
      polys: [number, number][][],
      mat: THREE.Material,
      depthOverride?: number,
    ) => {
      const opts = depthOverride
        ? { ...extrudeOpts, depth: depthOverride }
        : extrudeOpts;
      const d = opts.depth ?? 0.24;
      for (const poly of polys) {
        const geom = new THREE.ExtrudeGeometry(svgPolyToShape(poly, scale), opts);
        geom.translate(0, 0, -d * 0.5);
        geometries.push(geom);
        markGroup.add(new THREE.Mesh(geom, mat));
      }
    };

    addPart(WHITE_POLYS, whiteMat);
    addPart(GRAY_POLYS, grayMat);
    addPart(CORE_POLYS, coreMat, 0.28);

    logoGroup.add(markGroup);
    scene.add(logoGroup);

    let rafId = 0;
    let t = 0;
    const renderFrame = () => {
      t += 0.02;
      logoGroup.rotation.y += 0.024;
      logoGroup.rotation.x = 0.22 + Math.sin(t) * 0.06;
      coreMat.emissiveIntensity = 0.32 + Math.sin(t * 1.8) * 0.12;
      renderer?.render(scene, camera);
      rafId = window.requestAnimationFrame(renderFrame);
    };
    rafId = window.requestAnimationFrame(renderFrame);

    return () => {
      window.cancelAnimationFrame(rafId);
      geometries.forEach((g) => g.dispose());
      whiteMat.dispose();
      grayMat.dispose();
      coreMat.dispose();
      renderer?.dispose();
    };
  }, [visible]);

  if (!visible) return null;

  const clampedProgress =
    typeof progress === "number" ? Math.max(0, Math.min(100, progress)) : undefined;

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="caspcore-loading-overlay"
      className="fixed inset-0 z-50 flex flex-col items-center justify-center px-6 select-none"
      style={{
        background:
          "radial-gradient(ellipse at center, rgba(5, 6, 8, 0.50) 0%, rgba(5, 6, 8, 0.78) 68%, rgba(5, 6, 8, 0.90) 100%)",
        backdropFilter: "blur(4px)",
        WebkitBackdropFilter: "blur(4px)",
      }}
    >
      {/* Left/right side-edge atmospheric blur so screen sides soften naturally */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          backdropFilter: "blur(12px)",
          WebkitBackdropFilter: "blur(12px)",
          maskImage:
            "linear-gradient(to right, rgba(0,0,0,1) 0%, rgba(0,0,0,0) 28%, rgba(0,0,0,0) 72%, rgba(0,0,0,1) 100%)",
          WebkitMaskImage:
            "linear-gradient(to right, rgba(0,0,0,1) 0%, rgba(0,0,0,0) 28%, rgba(0,0,0,0) 72%, rgba(0,0,0,1) 100%)",
        }}
      />

      <div className="relative z-10 flex flex-col items-center gap-4 text-center">
        <div className="relative flex h-[168px] w-[168px] items-center justify-center">
          {webglFailed ? (
            <img
              src="/brand/mark-color.svg"
              width={96}
              height={96}
              alt="CaspCore"
              className="animate-[spin_2.6s_linear_infinite]"
            />
          ) : (
            <canvas
              ref={canvasRef}
              width={168}
              height={168}
              aria-label="CaspCore 3D Loading"
              className="h-[168px] w-[168px] block"
            />
          )}
        </div>

        <div className="space-y-1.5 max-w-md">
          <p className="text-sm font-medium tracking-tight text-[#F4F6FA]">{label}</p>
          {sublabel && <p className="text-xs text-[#9AA5B8]">{sublabel}</p>}
        </div>

        {clampedProgress !== undefined && (
          <div className="w-56 overflow-hidden rounded-full bg-white/10 h-1.5">
            <div
              className="h-full rounded-full bg-[#2388F5] transition-[width] duration-200"
              style={{ width: `${clampedProgress}%` }}
            />
          </div>
        )}

        {action && <div className="pt-1">{action}</div>}
      </div>
    </div>
  );
}

export function CaspCoreMiniSpinner({
  size = 16,
  className = "",
}: {
  size?: number;
  className?: string;
}) {
  return (
    <img
      src="/brand/mark-color.svg"
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      className={`cc-mini-spin3d inline-block shrink-0 select-none ${className}`.trim()}
    />
  );
}
