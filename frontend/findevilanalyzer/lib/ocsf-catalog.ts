/** Types for GET /api/ocsf-catalog/ — thin viewer types only (no field inventories). */

export type CatalogStatus = "ok" | "missing" | "invalid";

export interface OcsfCatalogSummary {
  artifact_type: string;
  title?: string;
  ocsf_version?: string;
  class_uids?: number[];
  catalog_status: CatalogStatus;
  documentation_md?: string;
  error?: string;
}

export interface OcsfCatalogListResponse {
  count: number;
  results: OcsfCatalogSummary[];
}

export interface FieldDescriptor {
  path: string;
  type: string;
  description: string;
  required: boolean;
  applies_to_class_uids?: number[];
}

export interface ClassDescriptor {
  class_uid: number;
  name: string;
  category_uid?: number;
  schema_url?: string;
  description?: string;
}

export interface ActivityMapping {
  source: string;
  activity_id: number;
  meaning: string;
  applies_to_class_uids?: number[];
}

export interface EventDispatchEntry {
  channel: string;
  event_id: number;
  class_uid: number;
  activity_id?: number;
  dossier_path?: string;
  notes?: string;
}

export interface ObjectGroup {
  name: string;
  description?: string;
  applies_to_class_uids?: number[];
  fields: FieldDescriptor[];
}

export interface OcsfCatalogDocument {
  artifact_type: string;
  title: string;
  ocsf_version: string;
  documentation_md?: string;
  notes?: string;
  classes: ClassDescriptor[];
  activity_mappings?: ActivityMapping[];
  event_dispatch?: EventDispatchEntry[];
  objects: ObjectGroup[];
  unmapped: FieldDescriptor[];
  uploader_fields: FieldDescriptor[];
  examples: string[];
  dynamic_key_patterns?: string[];
}

export interface CatalogErrorBody {
  code?: string;
  detail?: string;
  artifact_type?: string;
}
