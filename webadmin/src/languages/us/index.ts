import { administration } from "./administration.ts";
import { hubMonitoring } from "./hub-monitoring.ts";
import { common } from "./common.ts";

export const us = {
  ...administration,
  ...hubMonitoring,
  ...common,
} as const;

export type Copy = Record<keyof typeof us, string>;
