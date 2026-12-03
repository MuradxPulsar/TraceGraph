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
      color: "#F4F6FA",
      "font-family": "Inter, system-ui, sans-serif",
      "font-size": "11px",
      "text-valign": "bottom",
      "text-margin-y": 7,
      "text-wrap": "wrap",
      "text-max-width": "148px",
      "background-color": "#0D1119",
      "border-width": 1.8,
      "border-color": "#00FFAA",
      "underlay-color": "#000000",
      "underlay-padding": 5,
      "underlay-opacity": 0.48,
      "underlay-shape": "round-rectangle",
      width: 36,
      height: 36,
      shape: "round-rectangle",
    },
  },
  {
    selector: 'node[nodeType = "host"]',
    style: {
      shape: "hexagon",
      width: 44,
      height: 44,
      "border-color": "#2388F5",
      "background-color": "#0B1628",
      "underlay-color": "#1677D2",
      "underlay-padding": 6,
      "underlay-opacity": 0.18,
      "underlay-shape": "ellipse",
    },
  },
  {
    selector: 'node[isTamper = "true"]',
    style: {
      "border-style": "dashed",
      "border-color": "#F59E0B",
      "background-color": "#1C1408",
    },
  },
  {
    selector: 'node[kind = "inference"]',
    style: {
      "border-style": "dashed",
      "border-width": 2.4,
      "border-color": "#F59E0B",
      "background-color": "#1E1508",
      "underlay-color": "#F59E0B",
      "underlay-padding": 6,
      "underlay-opacity": 0.16,
      "underlay-shape": "ellipse",
      shape: "diamond",
      width: 40,
      height: 40,
    },
  },
  {
    selector: 'node[isStress = "true"]',
    style: {
      width: 8,
      height: 8,
      label: "",
      "border-width": 1,
      "border-color": "#1E2533",
      "background-color": "#182030",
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
      "border-color": "#3B9EFF",
      "overlay-color": "#2388F5",
      "overlay-opacity": 0.22,
      "overlay-padding": 8,
    },
  },
  {
    selector: "node.selected-node",
    style: {
      "border-width": 3,
      "border-color": "#3B9EFF",
      "underlay-color": "#2388F5",
      "underlay-padding": 8,
      "underlay-opacity": 0.28,
      "underlay-shape": "ellipse",
    },
  },
  {
    selector: "edge",
    style: {
      width: 1.8,
      "line-color": "#2A3346",
      "target-arrow-color": "#2A3346",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
      label: "data(label)",
      color: "#8B94A7",
      "font-size": "9px",
      "font-family": "JetBrains Mono, monospace",
      "text-background-color": "#050608",
      "text-background-opacity": 0.88,
      "text-background-padding": "2px",
    },
  },
  {
    selector: 'edge[kind = "inference"]',
    style: {
      "line-style": "dashed",
      "line-dash-pattern": [6, 4],
      "line-color": "#F59E0B",
      "target-arrow-color": "#F59E0B",
    },
  },
  {
    selector: "edge.path-active",
    style: {
      width: 2.8,
      "line-style": "dashed",
      "line-dash-pattern": [8, 4],
      "line-color": "#3B9EFF",
      "target-arrow-color": "#3B9EFF",
      color: "#F4F6FA",
      "z-index": 20,
    },
  },
  {
    selector: 'edge[kind = "inference"].path-active',
    style: {
      width: 3,
      "line-style": "dashed",
      "line-dash-pattern": [8, 4],
      "line-color": "#F59E0B",
      "target-arrow-color": "#F59E0B",
      color: "#F59E0B",
      "z-index": 20,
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
      "line-color": "#3B9EFF",
      "target-arrow-color": "#3B9EFF",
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
    cy.edges().removeClass("replay-active path-active dimmed");

    const hasReplay = Boolean(activeReplayNodeIds && activeReplayNodeIds.length > 0);

    if (selectedNodeId) {
      const sel = cy.getElementById(selectedNodeId);
      if (sel.length > 0) {
        sel.addClass("selected-node");
        if (!hasReplay) {
          sel.connectedEdges().addClass("path-active");
        }
      }
    }

    if (hasReplay && activeReplayNodeIds) {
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

  // Lightweight Ghost Node pulse + luminous animated flow on selected connection paths
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || reduceMotion || !canUseCanvas2d()) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) return;

    let pulseHigh = false;
    const pulseTimer = window.setInterval(() => {
      pulseHigh = !pulseHigh;
      const ghostNodes = cy.nodes('[kind = "inference"]');
      ghostNodes.style({
        "border-width": pulseHigh ? 3.2 : 2,
        "border-opacity": pulseHigh ? 1 : 0.52,
      });
    }, 900);

    let dashOffset = 0;
    const flowTimer = window.setInterval(() => {
      const activeEdges = cy.edges(".path-active");
      if (activeEdges.length === 0) return;
      dashOffset = (dashOffset - 2) % 24;
      activeEdges.style("line-dash-offset", dashOffset);
    }, 80);

    return () => {
      window.clearInterval(pulseTimer);
      window.clearInterval(flowTimer);
    };
  }, [elements, reduceMotion]);

  return (
    <div
      className={`casp-graph-stage relative w-full overflow-hidden rounded-[12px] border border-white/[0.09] ${heightClassName}`}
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
