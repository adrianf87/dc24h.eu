import type { Copy } from "../us";
import { administration } from "./administration.ts";
import { hubMonitoring } from "./hub-monitoring.ts";
import { common } from "./common.ts";

export const pl = {
  ...administration,
  ...hubMonitoring,
  ...common,
} satisfies Copy;
