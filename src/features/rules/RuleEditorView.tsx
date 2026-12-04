import { CheckCircle2, Code2, Save, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { CaspCoreLoadingOverlay } from "@/components/shared/CaspCoreLoadingOverlay";
import { ArtifactSourcePill, UtcTimestamp } from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";

export function RuleEditorView() {
  const rules = useTraceStore((s) => s.rules);
  const toggleRule = useTraceStore((s) => s.toggleRule);
  const updateRuleCode = useTraceStore((s) => s.updateRuleCode);
  const updateRuleParams = useTraceStore((s) => s.updateRuleParams);
  const reanalyzeActiveCase = useTraceStore((s) => s.reanalyzeActiveCase);
  const dataMode = useTraceStore((s) => s.dataMode);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);

  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(rules[0]?.id ?? null);
  const activeRule = rules.find((r) => r.id === selectedRuleId) ?? rules[0] ?? null;

  const [draftCode, setDraftCode] = useState(activeRule?.code ?? "");
  const [draftParams, setDraftParams] = useState<Record<string, number | string | boolean>>(
    activeRule?.params ?? {},
  );
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [reanalyzing, setReanalyzing] = useState(false);

  useEffect(() => {
    if (activeRule) {
      setDraftCode(activeRule.code);
      setDraftParams(activeRule.params ?? {});
      setStatusMessage(null);
    }
  }, [activeRule?.id, activeRule]);

  const lines = draftCode.split("\n");

  const handleValidate = () => {
    const hasTitle = /^\s*title:/m.test(draftCode);
    const hasBody = draftCode.trim().length > 15;
    setStatusMessage(
      hasTitle && hasBody
        ? "Syntax valid (mock rule schema verified)"
        : "Validation hint: rule should include a `title:` field and detection logic.",
    );
  };

  const handleSave = async () => {
    if (!activeRule) return;
    await updateRuleCode(activeRule.id, draftCode);
    setStatusMessage(`Saved changes to ${activeRule.name}`);
  };

  const handleSaveParams = async () => {
    if (!activeRule) return;
    await updateRuleParams(activeRule.id, draftParams);
    setStatusMessage(`Saved detector thresholds to SQLite for ${activeRule.name}`);
  };

  const handleReanalyze = async () => {
    if (!activeCaseId || dataMode !== "real") return;
    setReanalyzing(true);
    try {
      await reanalyzeActiveCase();
      setStatusMessage("Re-analyzed active case using updated SQLite detector thresholds.");
    } finally {
      setReanalyzing(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <CaspCoreLoadingOverlay
        visible={reanalyzing}
        label="Qaydalar yenidən təhlil edilir..."
        sublabel="Re-correlating forensic artifacts & Ghost Nodes"
      />
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <span className="font-forensic text-xs text-[#8B94A7]">
              {rules.filter((r) => r.enabled).length} / {rules.length} detectors active · SQLite
              persisted
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#F4F6FA]"
          >
            Rule Editor
          </h2>
          <p className="mt-1 text-sm text-[#8B94A7]">
            Configure real SQLite-backed anti-forensic detectors and thresholds. Free-form
            YAML/Sigma code remains UI-only preview.
          </p>
        </div>

        {dataMode === "real" && activeCaseId && (
          <Button
            size="sm"
            variant="secondary"
            data-testid="reanalyze-case-btn"
            disabled={reanalyzing}
            onClick={() => void handleReanalyze()}
          >
            {reanalyzing ? "Re-analyzing..." : "Re-analyze Active Case"}
          </Button>
        )}
      </div>

      {/* Documented Confidence Policy Banner */}
      <Card data-testid="confidence-policy-card" className="border-[#2388F5]/35 bg-[#2388F5]/5">
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
          <div className="font-semibold text-[#F4F6FA]">Standardized Confidence Policy</div>
          <div className="flex flex-wrap items-center gap-3 text-[#8B94A7]">
            <span>
              <strong className="text-[#00FFAA]">high</strong> = 2+ independent artifact families
              agree
            </span>
            <span>
              <strong className="text-[#F59E0B]">medium</strong> = 1 strong artifact family
            </span>
            <span>
              <strong className="text-[#F4F6FA]">low</strong> = weak or ambiguous heuristic signal
            </span>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Rule List */}
        <Card className="lg:col-span-5">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Detection &amp; Correlation Rules</CardTitle>
            <CardDescription>Toggle rule activation or select a rule to edit.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {rules.map((rule) => {
              const isSelected = activeRule?.id === rule.id;
              return (
                <div
                  key={rule.id}
                  data-testid={`rule-item-${rule.id}`}
                  className={cn(
                    "flex items-start justify-between gap-3 rounded-[10px] border p-3 transition-colors duration-150",
                    isSelected
                      ? "border-[#2388F5] bg-[#2388F5]/10"
                      : "border-white/[0.09] bg-[#050608] hover:border-[#2B3448]",
                  )}
                >
                  <button
                    type="button"
                    data-testid={`select-rule-${rule.id}`}
                    onClick={() => setSelectedRuleId(rule.id)}
                    className="flex flex-1 flex-col gap-1 text-left"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs font-semibold text-[#F4F6FA]">{rule.name}</span>
                      {rule.mitreId && (
                        <span className="font-forensic text-[11px] text-[#3B9EFF]">
                          {rule.mitreId}
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] leading-relaxed text-[#8B94A7]">{rule.description}</p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {rule.sources.map((src) => (
                        <ArtifactSourcePill key={src} source={src} />
                      ))}
                    </div>
                  </button>

                  <Switch
                    aria-label={`Toggle ${rule.name}`}
                    data-testid={`toggle-rule-${rule.id}`}
                    checked={rule.enabled}
                    onCheckedChange={(checked) => void toggleRule(rule.id, checked)}
                  />
                </div>
              );
            })}
          </CardContent>
        </Card>

        {/* Code-Style Editor */}
        <Card className="lg:col-span-7">
          {activeRule ? (
            <>
              <CardHeader className="border-b border-white/[0.09] pb-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Code2 className="h-4 w-4 text-[#2388F5]" />
                    <CardTitle data-testid="editor-rule-title">{activeRule.name}</CardTitle>
                    <Badge variant={activeRule.enabled ? "verified" : "neutral"}>
                      {activeRule.enabled ? "Enabled" : "Disabled"}
                    </Badge>
                  </div>

                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid="validate-rule-btn"
                      onClick={handleValidate}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Validate
                    </Button>
                    <Button size="sm" data-testid="save-rule-btn" onClick={() => void handleSave()}>
                      <Save className="h-3.5 w-3.5" />
                      Save Rule
                    </Button>
                  </div>
                </div>
                <CardDescription className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span>Format: {activeRule.language}</span>
                  <span>
                    Last updated: <UtcTimestamp iso={activeRule.lastModifiedAt} />
                  </span>
                </CardDescription>
              </CardHeader>

              <CardContent className="p-4">
                {Object.keys(draftParams).length > 0 && (
                  <div
                    data-testid="rule-params-panel"
                    className="mb-4 rounded-[10px] border border-white/[0.09] bg-[#050608] p-3"
                  >
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#F4F6FA]">
                        Real Detector Thresholds (Persisted in SQLite)
                      </span>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="save-rule-params-btn"
                        onClick={() => void handleSaveParams()}
                      >
                        Save Thresholds
                      </Button>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {Object.entries(draftParams).map(([key, val]) => (
                        <label
                          key={key}
                          className="flex items-center justify-between gap-2 rounded-[8px] border border-white/[0.09] bg-[#0B0E14] px-2.5 py-1.5 text-xs"
                        >
                          <span className="font-forensic text-[11px] text-[#8B94A7]">{key}</span>
                          <input
                            type="number"
                            data-testid={`param-input-${key}`}
                            value={Number(val)}
                            onChange={(e) =>
                              setDraftParams((prev) => ({
                                ...prev,
                                [key]: Number(e.target.value),
                              }))
                            }
                            className="w-24 rounded border border-white/[0.09] bg-[#050608] px-2 py-0.5 text-right font-forensic text-xs text-[#F4F6FA] focus:border-[#2388F5] focus:outline-none"
                          />
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#8B94A7]">
                  <span>Rule DSL Definition (UI-only preview)</span>
                  <span className="font-forensic">
                    {activeRule.isRealDetector
                      ? "Backed by native Python detector"
                      : "Mock / Preview"}
                  </span>
                </div>

                <div className="flex overflow-hidden rounded-[10px] border border-white/[0.09] bg-[#050608]">
                  <div
                    aria-hidden="true"
                    className="select-none border-r border-white/[0.09] bg-[#0E1118] px-4 py-4 text-right font-forensic text-xs leading-6 text-[#8B94A7]/60"
                  >
                    {lines.map((_, idx) => (
                      <div key={idx}>{idx + 1}</div>
                    ))}
                  </div>
                  <textarea
                    aria-label="Rule definition editor"
                    data-testid="rule-code-textarea"
                    spellCheck={false}
                    rows={Math.max(12, lines.length + 2)}
                    value={draftCode}
                    onChange={(e) => setDraftCode(e.target.value)}
                    className="w-full resize-none bg-transparent p-3 font-forensic text-xs leading-6 text-[#F4F6FA] focus:outline-none"
                  />
                </div>

                {statusMessage && (
                  <div
                    data-testid="rule-editor-status"
                    className="mt-3 flex items-center gap-1.5 text-xs text-[#00FFAA]"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {statusMessage}
                  </div>
                )}
              </CardContent>
            </>
          ) : (
            <CardContent className="py-12 text-center text-xs text-[#8B94A7]">
              Select a rule to inspect or edit.
            </CardContent>
          )}
        </Card>
      </div>
    </div>
  );
}
