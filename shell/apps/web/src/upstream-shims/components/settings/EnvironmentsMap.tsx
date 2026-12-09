import type { ReactNode } from "react";
import type { EnvironmentId } from "@stock/contracts";
import type { EnvironmentPresentation } from "~/state/environments";

export function EnvironmentsMap(_props: Record<string, unknown> & {
  renderSavedEnvironment?: (environment: EnvironmentPresentation) => ReactNode;
  renderConnectMachine?: (environmentId: EnvironmentId) => ReactNode;
}) { return null; }
