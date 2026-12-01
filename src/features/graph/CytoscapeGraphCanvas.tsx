import cytoscape, {
  type Core,
  type ElementDefinition,
  type NodeSingular,
  type StylesheetStyle,
} from "cytoscape";
import { useEffect, useMemo, useRef } from "react";
import type { GraphEdge, GraphNode } from "@/types/forensics";

interface CytoscapeGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId?: string | null;
  activeReplayNodeIds?: string[];
  activeReplayEdgeIds?: string[];
  reduceMotion?: boolean;
  stressTestExtraNodes?: number;
  onSelectNode?: (node: GraphNode) => void;
  heightClassName?: string;
}

function canUseCanvas2d(): boolean {
  if (typeof document === "undefined") return false;
  if (typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent)) {
    return false;
  }
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext && canvas.getContext("2d"));
  } catch {
    return false;
  }
}

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  "node-host-lab01": { x: 110, y: 210 },
  "node-proc-svchost-update": { x: 310, y: 210 },
  "node-ghost-mimikatz-file": { x: 520, y: 110 },
  "node-ghost-mimikatz-proc": { x: 720, y: 110 },
  "node-ghost-lsass-access": { x: 930, y: 110 },
  "node-usnjrnl-reset": { x: 930, y: 230 },
  "node-evtx-security": { x: 560, y: 310 },
  "node-srum-exfil": { x: 560, y: 405 },
  "node-ws04-host": { x: 320, y: 210 },
};

const CYTOSCAPE_STYLES: StylesheetStyle[] = [
  {
    selector: "node",
    style: {
      label: "data(label)",
      color: "#E6E8EE",
      "font-family": "Inter, system-ui, sans-serif",
      "font-size": "11px",
      "text-valign": "bottom",
      "text-margin-y": 6,
      "text-wrap": "wrap",
      "text-max-width": "140px",
      "background-color": "#171B24",
      "border-width": 2,
      "border-color": "#35C7E8",
      width: 34,
      height: 34,
      shape: "round-rectangle",
    },
  },
  {
    selector: 'node[nodeType = "host"]',
    style: {
      shape: "hexagon",
      width: 42,
      height: 42,
      "border-color": "#7C5CFF",
      "background-color": "#1A1633",
    },
  },
  {
    selector: 'node[isTamper = "true"]',
    style: {
      "border-color": "#FF4D5E",
      "background-color": "#261219",
    },
  },
  {
    selector: 'node[kind = "inference"]',
    style: {
      "border-style": "dashed",
      "border-width": 2.5,
      "border-color": "#FF4D5E",
      "background-color": "#2A1219",
      shape: "diamond",
      width: 38,
      height: 38,
    },
  },
  {
    selector: 'node[isStress = "true"]',
    style: {
      width: 8,
      height: 8,
      label: "",
      "border-width": 1,
      "border-color": "#1E2330",
      "background-color": "#262D3D",
      opacity: 0.55,
    },
  },
  {
    selector: "node.dimmed",
    style: {
      opacity: 0.22,
    },
  },
  {
    selector: "node.replay-active",
    style: {
      opacity: 1,
      "border-width": 3.5,
      "border-color": "#7C5CFF",
      "overlay-color": "#7C5CFF",
      "overlay-opacity": 0.25,
      "overlay-padding": 8,
    },
  },
  {
    selector: "node.selected-node",
    style: {
      "border-width": 3.5,
      "border-color": "#7C5CFF",
    },
  },
  {
    selector: "edge",
    style: {
      width: 2,
      "line-color": "#2D364A",
      "target-arrow-color": "#2D364A",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
      label: "data(label)",
      color: "#8A91A3",
      "font-size": "9px",
      "font-family": "JetBrains Mono, monospace",
      "text-background-color": "#0B0D12",
      "text-background-opacity": 0.85,
      "text-background-padding": "2px",
    },
  },
  {
    selector: 'edge[kind = "inference"]',
    style: {
      "line-style": "dashed",
      "line-color": "#FF4D5E",
      "target-arrow-color": "#FF4D5E",
    },
  },
  {
    selector: "edge.dimmed",
    style: {
      opacity: 0.16,
    },
  },
  {
    selector: "edge.replay-active",
    style: {
      opacity: 1,
      width: 3,
      "line-color": "#7C5CFF",
      "target-arrow-color": "#7C5CFF",
    },
  },
];

export function CytoscapeGraphCanvas({
  nodes,
  edges,
  selectedNodeId = null,
  activeReplayNodeIds,
  activeReplayEdgeIds,
  reduceMotion = false,
  stressTestExtraNodes = 0,
  onSelectNode,
  heightClassName = "h-[430px]",
}: CytoscapeGraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const nodesMapRef = useRef<Map<string, GraphNode>>(new Map());
  const onSelectNodeRef = useRef(onSelectNode);
  onSelectNodeRef.current = onSelectNode;

  const elements = useMemo<ElementDefinition[]>(() => {
    const map = new Map<string, GraphNode>();
    const defs: ElementDefinition[] = [];

    const colIndex: Record<string, number> = {
      host: 0,
      "log-channel": 0,
      file: 0,
      process: 0,
      network: 0,
      "ghost-process": 0,
      "ghost-file": 0,
    };

    nodes.forEach((n) => {
      map.set(n.id, n);
      const preset = NODE_POSITIONS[n.id];
      let position = preset;
      if (!position) {
        let colX = 430;
        let slotKey = "mid";
        if (n.nodeType === "host") {
          colX = 110;
          slotKey = "host";
        } else if (n.kind === "inference") {
          colX = 760;
          slotKey = "ghost";
        }
        const row = colIndex[slotKey] ?? 0;
        colIndex[slotKey] = row + 1;
        position = { x: colX, y: 110 + row * 115 };
      }
      defs.push({
        group: "nodes",
        data: {
          id: n.id,
          label: n.kind === "inference" ? `[Inference] ${n.label}` : n.label,
          kind: n.kind,
          nodeType: n.nodeType,
          isTamper: n.isTamper ? "true" : "false",
          isStress: "false",
        },
        position,
      });
    });

    // Optional deterministic 500+ node stress baseline (fact telemetry dots)
    for (let i = 0; i < stressTestExtraNodes; i++) {
      const col = i % 25;
      const row = Math.floor(i / 25);
      defs.push({
        group: "nodes",
        data: {
          id: `stress-node-${i}`,
          label: "",
          kind: "fact",
          nodeType: "process",
          isTamper: "false",
          isStress: "true",
        },
        position: { x: 40 + col * 42, y: 40 + row * 24 },
      });
    }

    const visibleNodeIds = new Set(nodes.map((n) => n.id));
    edges.forEach((e) => {
      if (visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target)) {
        defs.push({
          group: "edges",
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.label,
            kind: e.kind,
          },
        });
      }
    });

    nodesMapRef.current = map;
    return defs;
  }, [nodes, edges, stressTestExtraNodes]);

  // Initialize / rebuild Cytoscape instance when elements change
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const headless = !canUseCanvas2d();
    const cy = cytoscape({
      container: headless ? undefined : container,
      headless,
      elements,
      style: CYTOSCAPE_STYLES,
      layout: { name: "preset", fit: true, padding: 36 },
      minZoom: 0.35,
      maxZoom: 2.5,
    });

    cy.on("tap", "node", (evt) => {
      const targetNode = evt.target as NodeSingular;
      const id = targetNode.id();
      const node = nodesMapRef.current.get(id);
      if (node && onSelectNodeRef.current) {
        onSelectNodeRef.current(node);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [elements]);

  // Apply selection & replay highlight classes without rebuilding layout
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.nodes().removeClass("selected-node replay-active dimmed");
    cy.edges().removeClass("replay-active dimmed");

    if (selectedNodeId) {
      cy.getElementById(selectedNodeId).addClass("selected-node");
    }

    if (activeReplayNodeIds && activeReplayNodeIds.length > 0) {
      const nodeSet = new Set(activeReplayNodeIds);
      const edgeSet = new Set(activeReplayEdgeIds ?? []);
      cy.nodes().forEach((ele) => {
        if (nodeSet.has(ele.id())) {
          ele.addClass("replay-active");
        } else {
          ele.addClass("dimmed");
        }
      });
      cy.edges().forEach((ele) => {
        if (edgeSet.has(ele.id())) {
          ele.addClass("replay-active");
        } else {
          ele.addClass("dimmed");
        }
      });
    }
  }, [selectedNodeId, activeReplayNodeIds, activeReplayEdgeIds, elements]);

  // Lightweight Ghost Node pulse: touches ONLY kind="inference" nodes (~3 nodes),
  // respects prefers-reduced-motion, and keeps 500+ node pan/zoom smooth.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || reduceMotion || !canUseCanvas2d()) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) return;

    let pulseHigh = false;
    const timer = window.setInterval(() => {
      pulseHigh = !pulseHigh;
      const ghostNodes = cy.nodes('[kind = "inference"]');
      ghostNodes.style({
        "border-width": pulseHigh ? 3.5 : 2,
        "border-opacity": pulseHigh ? 1 : 0.5,
      });
    }, 850);

    return () => window.clearInterval(timer);
  }, [elements, reduceMotion]);

  return (
    <div
      className={`relative w-full overflow-hidden rounded-[10px] border border-[#1E2330] bg-[#0B0D12] ${heightClassName}`}
    >
      <div
        ref={containerRef}
        data-testid="cytoscape-canvas"
        className="h-full w-full"
        aria-label="Ghost Graph Topology"
      />
    </div>
  );
}
