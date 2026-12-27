export interface AuthenticatedPrincipal {
  userId: string;
  email: string | null;
  sessionId: string | null;
}

export interface ReadinessCheckItem {
  id: string;
  label: string;
  module: string;
  status: "ready" | "unconfigured" | "planned";
  detail: string;
}
