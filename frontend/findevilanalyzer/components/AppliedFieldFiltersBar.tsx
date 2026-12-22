'use client';

import { Plus, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover';
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  FIELD_FILTER_OPS,
  hostnameFilterOpAbbrev,
  hostnameFilterOpLabel,
  listFilterableFieldOptions,
  valueAfterFieldChange,
  type FieldFilterRule,
  type HostnameFilterOp,
} from '@/lib/field-filters';

const NEW_EDITOR_ID = '__new__';

export interface AppliedFieldFiltersBarProps {
  rules: FieldFilterRule[];
  onApplyNew: (field: string, op: HostnameFilterOp, value: string) => void;
  onApplyEdit: (
    id: string,
    field: string,
    op: HostnameFilterOp,
    value: string
  ) => void;
  onRemove: (id: string) => void;
  onClearAll: () => void;
}

interface EditorDraft {
  field: string;
  op: HostnameFilterOp;
  value: string;
}

function emptyDraft(): EditorDraft {
  return { field: '', op: 'eq', value: '' };
}

function draftFromRule(rule: FieldFilterRule): EditorDraft {
  return { field: rule.field, op: rule.op, value: rule.value };
}

function FieldFilterEditorForm({
  draft,
  extraFields,
  applyDisabled,
  onDraftChange,
  onApply,
  onCancel,
}: {
  draft: EditorDraft;
  extraFields: string[];
  applyDisabled: boolean;
  onDraftChange: (next: EditorDraft) => void;
  onApply: () => void;
  onCancel: () => void;
}) {
  const options = useMemo(
    () => listFilterableFieldOptions(extraFields),
    [extraFields]
  );

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="applied-filter-field">Field</Label>
        <Select
          value={draft.field || undefined}
          onValueChange={(field) =>
            onDraftChange({
              ...draft,
              field,
              value: valueAfterFieldChange(draft.field, field, draft.value),
            })
          }
        >
          <SelectTrigger id="applied-filter-field" className="font-mono text-sm">
            <SelectValue placeholder="Field" />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {options.map((o) => (
                <SelectItem key={o.esField} value={o.esField} className="font-mono">
                  {o.esField}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="applied-filter-op">Operator</Label>
        <Select
          value={draft.op}
          onValueChange={(op) =>
            onDraftChange({ ...draft, op: op as HostnameFilterOp })
          }
        >
          <SelectTrigger id="applied-filter-op">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {FIELD_FILTER_OPS.map((o) => (
                <SelectItem key={o.op} value={o.op}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="applied-filter-value">Value</Label>
        <Input
          id="applied-filter-value"
          autoFocus
          value={draft.value}
          onChange={(e) => onDraftChange({ ...draft, value: e.target.value })}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              if (!applyDisabled) onApply();
            }
          }}
          className="font-mono text-sm"
          placeholder="Filter value"
        />
      </div>
      <div className="flex justify-end gap-2 pt-1">
        <Button type="button" variant="outline" size="sm" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="button" size="sm" disabled={applyDisabled} onClick={onApply}>
          Apply
        </Button>
      </div>
    </div>
  );
}

export function AppliedFieldFiltersBar({
  rules,
  onApplyNew,
  onApplyEdit,
  onRemove,
  onClearAll,
}: AppliedFieldFiltersBarProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState<EditorDraft>(emptyDraft);

  const applyDisabled = !draft.field.trim() || !draft.value.trim();

  const closeEditor = () => {
    setEditingId(null);
    setDraft(emptyDraft());
  };

  const applyEditor = () => {
    if (applyDisabled) return;
    if (editingId === NEW_EDITOR_ID) {
      onApplyNew(draft.field, draft.op, draft.value);
    } else if (editingId) {
      onApplyEdit(editingId, draft.field, draft.op, draft.value);
    }
    closeEditor();
  };

  return (
    <TooltipProvider delayDuration={300}>
      <div className="flex flex-wrap items-center gap-1.5">
        {rules.map((r) => (
          <Badge
            key={r.id}
            variant="outline"
            className="h-7 max-w-full gap-1 border-primary/30 bg-primary/5 py-0 pl-0.5 pr-0.5 font-normal"
          >
            <Popover
              open={editingId === r.id}
              onOpenChange={(open) => {
                if (open) {
                  setEditingId(r.id);
                  setDraft(draftFromRule(r));
                } else if (editingId === r.id) {
                  closeEditor();
                }
              }}
            >
              <Tooltip>
                <TooltipTrigger asChild>
                  <PopoverTrigger asChild>
                    <button
                      type="button"
                      className="flex min-w-0 items-center gap-1 py-0 pl-1.5 text-left"
                      aria-label={`Edit field filter ${r.field} ${hostnameFilterOpLabel(r.op)} ${r.value}`}
                    >
                      <span className="shrink-0 font-mono text-xs text-muted-foreground">
                        {hostnameFilterOpAbbrev(r.op)}
                      </span>
                      <span className="max-w-[120px] shrink-0 truncate font-mono text-xs text-muted-foreground">
                        {r.field}
                      </span>
                      <span className="max-w-[160px] truncate font-mono text-sm underline-offset-2 hover:underline">
                        {r.value}
                      </span>
                    </button>
                  </PopoverTrigger>
                </TooltipTrigger>
                <TooltipContent side="top" className="max-w-sm">
                  <p className="text-xs">
                    <span className="font-mono text-muted-foreground">{r.field}</span>{' '}
                    · {hostnameFilterOpLabel(r.op)} ·{' '}
                    <span className="font-mono break-all">{r.value}</span>
                  </p>
                </TooltipContent>
              </Tooltip>
              <PopoverContent align="start" className="w-80">
                <FieldFilterEditorForm
                  draft={draft}
                  extraFields={[r.field]}
                  applyDisabled={applyDisabled}
                  onDraftChange={setDraft}
                  onApply={applyEditor}
                  onCancel={closeEditor}
                />
              </PopoverContent>
            </Popover>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="size-7 shrink-0 rounded-md p-0 hover:bg-muted"
              aria-label={`Remove field filter ${r.field} ${r.value}`}
              onClick={() => {
                if (editingId === r.id) closeEditor();
                onRemove(r.id);
              }}
            >
              <X className="size-3.5" />
            </Button>
          </Badge>
        ))}
        <Popover
          open={editingId === NEW_EDITOR_ID}
          onOpenChange={(open) => {
            if (open) {
              setEditingId(NEW_EDITOR_ID);
              setDraft(emptyDraft());
            } else if (editingId === NEW_EDITOR_ID) {
              closeEditor();
            }
          }}
        >
          <PopoverTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="size-7 shrink-0 rounded-md p-0 text-muted-foreground"
              aria-label="Add field filter"
            >
              <Plus className="size-3.5" />
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-80">
            <FieldFilterEditorForm
              draft={draft}
              extraFields={[]}
              applyDisabled={applyDisabled}
              onDraftChange={setDraft}
              onApply={applyEditor}
              onCancel={closeEditor}
            />
          </PopoverContent>
        </Popover>
        {rules.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 shrink-0 px-2 text-xs text-muted-foreground"
            onClick={() => {
              closeEditor();
              onClearAll();
            }}
          >
            Clear all
          </Button>
        )}
      </div>
    </TooltipProvider>
  );
}
