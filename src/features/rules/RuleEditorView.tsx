import { CheckCircle2, Code2, Save, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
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

  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(rules[0]?.id ?? null);
  const activeRule = rules.find((r) => r.id === selectedRuleId) ?? rules[0] ?? null;

  const [draftCode, setDraftCode] = useState(activeRule?.code ?? "");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    if (activeRule) {
      setDraftCode(activeRule.code);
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

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-5">
      <div>
        <div className="mb-1 flex items-center gap-2">
          <Badge variant="accent">Screen 8</Badge>
          <span className="font-forensic text-xs text-[#8A91A3]">
            {rules.filter((r) => r.enabled).length} / {rules.length} rules active · UI-only editor
          </span>
        </div>
        <h2
          data-testid="screen-heading"
          className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
        >
          Rule Editor
        </h2>
        <p className="mt-1 text-sm text-[#8A91A3]">
          Enable or inspect anti-forensic correlation rules. Rules define how surviving artifacts
          produce facts or <span className="text-[#FF4D5E]">Inference</span> reconstructions.
        </p>
      </div>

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
                      ? "border-[#7C5CFF] bg-[#7C5CFF]/10"
                      : "border-[#1E2330] bg-[#0B0D12] hover:border-[#2C3347]",
                  )}
                >
                  <button
                    type="button"
                    data-testid={`select-rule-${rule.id}`}
                    onClick={() => setSelectedRuleId(rule.id)}
                    className="flex flex-1 flex-col gap-1 text-left"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs font-semibold text-[#E6E8EE]">{rule.name}</span>
                      {rule.mitreId && (
                        <span className="font-forensic text-[11px] text-[#35C7E8]">
                          {rule.mitreId}
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] leading-relaxed text-[#8A91A3]">{rule.description}</p>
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
              <CardHeader className="border-b border-[#1E2330] pb-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Code2 className="h-4 w-4 text-[#7C5CFF]" />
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
                <div className="flex overflow-hidden rounded-[10px] border border-[#1E2330] bg-[#0B0D12]">
                  <div
                    aria-hidden="true"
                    className="select-none border-r border-[#1E2330] bg-[#0E1118] px-3 py-3 text-right font-forensic text-xs leading-6 text-[#8A91A3]/60"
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
                    className="w-full resize-none bg-transparent p-3 font-forensic text-xs leading-6 text-[#E6E8EE] focus:outline-none"
                  />
                </div>

                {statusMessage && (
                  <div
                    data-testid="rule-editor-status"
                    className="mt-3 flex items-center gap-1.5 text-xs text-[#2ECC8F]"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {statusMessage}
                  </div>
                )}
              </CardContent>
            </>
          ) : (
            <CardContent className="py-12 text-center text-xs text-[#8A91A3]">
              Select a rule to inspect or edit.
            </CardContent>
          )}
        </Card>
      </div>
    </div>
  );
}
