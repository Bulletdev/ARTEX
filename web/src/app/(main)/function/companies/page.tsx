"use client";

import * as React from "react";
import { BrainIcon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { api } from "@/lib/api";
import type { Company, CompanyMemory, CompanyMemoryKind, CompanyMemoryState } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

const KINDS: CompanyMemoryKind[] = ["technique", "endpoint", "bundle", "credential", "pivot", "conclusion", "note"];
const STATES: CompanyMemoryState[] = ["valid", "negative", "candidate"];

const stateVariant: Record<CompanyMemoryState, "default" | "secondary" | "outline"> = {
  valid: "default",
  negative: "secondary",
  candidate: "outline",
};

interface Draft {
  id?: number;
  kind: CompanyMemoryKind;
  state: CompanyMemoryState;
  title: string;
  detail: string;
  confidence: number;
}

const emptyDraft: Draft = { kind: "technique", state: "valid", title: "", detail: "", confidence: 50 };

export default function CompanyMemoryPage() {
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [companyId, setCompanyId] = React.useState<number | null>(null);
  const [items, setItems] = React.useState<CompanyMemory[]>([]);
  const [kindFilter, setKindFilter] = React.useState<string>("all");
  const [loading, setLoading] = React.useState(false);
  const [draft, setDraft] = React.useState<Draft | null>(null);
  const [saving, setSaving] = React.useState(false);

  const loadCompanies = React.useCallback(async () => {
    try {
      const list = await api.companies();
      setCompanies(list);
      setCompanyId((cur) => cur ?? list[0]?.id ?? null);
    } catch (e) {
      toast.error(String(e));
    }
  }, []);

  const loadMemory = React.useCallback(async () => {
    if (companyId == null) return;
    setLoading(true);
    try {
      const list = await api.companyMemory(companyId, kindFilter === "all" ? undefined : kindFilter);
      setItems(list);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setLoading(false);
    }
  }, [companyId, kindFilter]);

  React.useEffect(() => {
    void loadCompanies();
  }, [loadCompanies]);
  React.useEffect(() => {
    void loadMemory();
  }, [loadMemory]);

  async function save() {
    if (!draft || companyId == null) return;
    if (!draft.title.trim()) {
      toast.error("Título obrigatório");
      return;
    }
    setSaving(true);
    try {
      if (draft.id) {
        await api.updateCompanyMemory(draft.id, {
          title: draft.title,
          detail: draft.detail,
          state: draft.state,
          confidence: draft.confidence,
        });
      } else {
        await api.addCompanyMemory(companyId, {
          kind: draft.kind,
          state: draft.state,
          title: draft.title,
          detail: draft.detail,
          confidence: draft.confidence,
        });
      }
      toast.success("Salvo");
      setDraft(null);
      await loadMemory();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteCompanyMemory(id);
      setItems((xs) => xs.filter((x) => x.id !== id));
    } catch (e) {
      toast.error(String(e));
    }
  }

  const negativeCount = items.filter((i) => i.state === "negative").length;

  return (
    <div className="flex h-[calc(100vh-6rem)] min-h-0 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <BrainIcon className="size-5 text-muted-foreground" />
          <h1 className="text-xl font-semibold tracking-tight">Memória de Alvo</h1>
          <span className="text-sm text-muted-foreground">
            {items.length} itens{negativeCount > 0 ? ` · ${negativeCount} negativos` : ""}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={companyId == null ? "" : String(companyId)} onValueChange={(v) => { setCompanyId(Number(v)); }}>
            <SelectTrigger className="w-64">
              <SelectValue placeholder="Empresa" />
            </SelectTrigger>
            <SelectContent>
              {companies.map((c) => (
                <SelectItem key={c.id} value={String(c.id)}>
                  {c.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={kindFilter} onValueChange={setKindFilter}>
            <SelectTrigger className="w-40">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">Todos tipos</SelectItem>
              {KINDS.map((k) => (
                <SelectItem key={k} value={k}>
                  {k}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" onClick={() => void loadMemory()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <Button size="sm" disabled={companyId == null} onClick={() => { setDraft({ ...emptyDraft }); }}>
            <PlusIcon className="size-4" /> Nova
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto pr-1">
        {items.length === 0 ? (
          <Card className="p-8 text-center text-sm text-muted-foreground">
            {companyId == null ? "Nenhuma empresa cadastrada." : "Sem memória para esta empresa."}
          </Card>
        ) : (
          <div className="flex flex-col gap-2">
            {items.map((m) => (
              <Card key={m.id} className="flex items-start gap-3 p-3">
                <div className="flex min-w-0 flex-1 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="outline">{m.kind}</Badge>
                    <Badge variant={stateVariant[m.state]}>{m.state}</Badge>
                    <span className="text-xs text-muted-foreground">{m.confidence}%</span>
                  </div>
                  <p className="text-sm font-medium break-words">{m.title}</p>
                  {m.detail && <p className="text-xs whitespace-pre-wrap text-muted-foreground">{m.detail}</p>}
                </div>
                <div className="flex shrink-0 gap-1">
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => {
                      setDraft({
                        id: m.id,
                        kind: m.kind,
                        state: m.state,
                        title: m.title,
                        detail: m.detail,
                        confidence: m.confidence,
                      });
                    }}
                  >
                    <PencilIcon className="size-4" />
                  </Button>
                  <Button variant="ghost" size="icon" onClick={() => void remove(m.id)}>
                    <Trash2Icon className="size-4" />
                  </Button>
                </div>
              </Card>
            ))}
          </div>
        )}
      </div>

      <Dialog open={draft != null} onOpenChange={(o) => { if (!o) setDraft(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{draft?.id ? "Editar memória" : "Nova memória"}</DialogTitle>
            <DialogDescription>Conhecimento durável reaproveitado por futuras tarefas desta empresa.</DialogDescription>
          </DialogHeader>
          {draft && (
            <FieldGroup>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel>Tipo</FieldLabel>
                  <Select
                    value={draft.kind}
                    onValueChange={(v) => { setDraft({ ...draft, kind: v as CompanyMemoryKind }); }}
                    disabled={!!draft.id}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {KINDS.map((k) => (
                        <SelectItem key={k} value={k}>
                          {k}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel>Estado</FieldLabel>
                  <Select value={draft.state} onValueChange={(v) => { setDraft({ ...draft, state: v as CompanyMemoryState }); }}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {STATES.map((s) => (
                        <SelectItem key={s} value={s}>
                          {s}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              </div>
              <Field>
                <FieldLabel>Título</FieldLabel>
                <Input value={draft.title} onChange={(e) => { setDraft({ ...draft, title: e.target.value }); }} />
              </Field>
              <Field>
                <FieldLabel>Detalhe / PoC</FieldLabel>
                <Textarea
                  rows={5}
                  value={draft.detail}
                  onChange={(e) => { setDraft({ ...draft, detail: e.target.value }); }}
                />
              </Field>
              <Field>
                <FieldLabel>Confiança ({draft.confidence}%)</FieldLabel>
                <Input
                  type="number"
                  min={0}
                  max={100}
                  value={draft.confidence}
                  onChange={(e) => { setDraft({ ...draft, confidence: Number(e.target.value) }); }}
                />
              </Field>
            </FieldGroup>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => { setDraft(null); }}>
              Cancelar
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              Salvar
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
