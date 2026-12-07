import i18n from "@/i18n/config";
import type { NewAssetType } from "@/lib/types";

const ASSET_TYPE_KEYS: Record<NewAssetType, string> = {
  app: "typeApp",
  endpoint: "typeEndpoint",
  ip: "typeIp",
  root_domain: "typeRootDomain",
  service: "typeService",
  subdomain: "typeSubdomain",
};

const TASK_ASSET_SOURCE_KEYS: Record<string, string> = {
  agent: "sourceAgent",
  anchor: "sourceAnchor",
  api: "sourceApi",
  company: "sourceCompany",
  legacy: "sourceLegacy",
  manual: "sourceManual",
  system: "sourceSystem",
  task: "sourceTask",
};

export function taskAssetTypeLabel(type: NewAssetType): string {
  return i18n.t(`assets:${ASSET_TYPE_KEYS[type]}`);
}

export function taskAssetSourceLabel(source: string): string {
  const key = TASK_ASSET_SOURCE_KEYS[source];
  return key ? i18n.t(`assets:${key}`) : source;
}
