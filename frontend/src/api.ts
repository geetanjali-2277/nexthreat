import type {
  AlertListParams,
  AlertOut,
  AlertPage,
  AlertUpdate,
  DashboardSummary,
  DeviceDetail,
  DeviceListParams,
  DevicePage,
  LoginCredentials,
  NetworkCreate,
  NetworkOut,
  PaginationParams,
  ScanCreate,
  ScanDetail,
  ScanOut,
  ScanPage,
  Token,
  UserCreate,
  UserOut,
  UserUpdate,
} from "./types";

const API_BASE_URL = (import.meta.env.VITE_API_URL ?? "").replace(/\/+$/, "");
const TOKEN_STORAGE_KEY = "nexthreat_access_token";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function getStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string): void {
  sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function clearStoredToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage errors when clearing session state
  }
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

function extractDetailMessage(body: unknown): string | null {
  if (typeof body !== "object" || body === null || !("detail" in body)) {
    return null;
  }

  const detail = (body as { detail: unknown }).detail;

  if (typeof detail === "string") {
    const trimmed = detail.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") {
          return item;
        }
        if (typeof item === "object" && item !== null && "msg" in item) {
          const msg = (item as { msg: unknown }).msg;
          if (typeof msg === "string" && msg.trim().length > 0) {
            return msg.trim();
          }
        }
        return null;
      })
      .filter((msg): msg is string => msg !== null);

    return messages.length > 0 ? messages.join("; ") : null;
  }

  return null;
}

async function parseErrorBody(res: Response): Promise<string | null> {
  const contentType = res.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    return null;
  }

  try {
    const data: unknown = await res.json();
    return extractDetailMessage(data);
  } catch {
    return null;
  }
}

interface RequestOptions extends RequestInit {
  skipAuth?: boolean;
  conflictMessage?: string;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { skipAuth = false, conflictMessage, headers: customHeaders, ...init } = options;
  const headers = new Headers(customHeaders);

  if (!skipAuth) {
    const token = getStoredToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
    });
  } catch {
    throw new ApiError(0, "Cannot reach the server");
  }

  if (!res.ok) {
    const serverDetail = await parseErrorBody(res);

    if (res.status === 401) {
      clearStoredToken();
      if (!skipAuth && unauthorizedHandler) {
        unauthorizedHandler();
      }
      throw new ApiError(
        401,
        serverDetail ?? (skipAuth ? "Invalid username or password" : "Session expired. Please sign in again."),
      );
    }

    if (res.status === 403) {
      throw new ApiError(403, serverDetail ?? "You do not have permission");
    }

    if (res.status === 409) {
      throw new ApiError(409, serverDetail ?? conflictMessage ?? "Request conflicts with existing state");
    }

    if (res.status === 429) {
      throw new ApiError(429, serverDetail ?? "Too many attempts, please wait and try again");
    }

    if (res.status === 404) {
      throw new ApiError(404, serverDetail ?? "Resource not found");
    }

    if (res.status === 400 || res.status === 422) {
      throw new ApiError(res.status, serverDetail ?? "Invalid request");
    }

    throw new ApiError(res.status, serverDetail ?? `Request failed (${res.status})`);
  }

  if (res.status === 204 || res.headers.get("content-length") === "0") {
    return undefined as T;
  }

  const contentType = res.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

function buildQuery(params: Record<string, string | number | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const query = search.toString();
  return query ? `?${query}` : "";
}

export function healthCheck(): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/health", { skipAuth: true });
}

export function login(credentials: LoginCredentials): Promise<Token> {
  const body = new URLSearchParams();
  body.set("username", credentials.username);
  body.set("password", credentials.password);

  return request<Token>("/api/v1/auth/login", {
    method: "POST",
    skipAuth: true,
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body.toString(),
  });
}

export function getMe(): Promise<UserOut> {
  return request<UserOut>("/api/v1/auth/me");
}

export function getDashboardSummary(): Promise<DashboardSummary> {
  return request<DashboardSummary>("/api/v1/dashboard/summary");
}

export function listDevices(params: DeviceListParams = {}): Promise<DevicePage> {
  const query = buildQuery({
    q: params.q,
    page: params.page,
    page_size: params.page_size,
  });
  return request<DevicePage>(`/api/v1/devices${query}`);
}

export function getDevice(deviceId: number): Promise<DeviceDetail> {
  return request<DeviceDetail>(`/api/v1/devices/${deviceId}`);
}

export function listScans(params: PaginationParams = {}): Promise<ScanPage> {
  const query = buildQuery({
    page: params.page,
    page_size: params.page_size,
  });
  return request<ScanPage>(`/api/v1/scans${query}`);
}

export function startScan(payload: ScanCreate): Promise<ScanOut> {
  return request<ScanOut>("/api/v1/scans", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    conflictMessage: "A scan is already running",
  });
}

export function getScan(scanId: number): Promise<ScanDetail> {
  return request<ScanDetail>(`/api/v1/scans/${scanId}`);
}

export function listAlerts(params: AlertListParams = {}): Promise<AlertPage> {
  const query = buildQuery({
    severity: params.severity,
    status: params.status,
    alert_type: params.alert_type,
    page: params.page,
    page_size: params.page_size,
  });
  return request<AlertPage>(`/api/v1/alerts${query}`);
}

export function getAlert(alertId: number): Promise<AlertOut> {
  return request<AlertOut>(`/api/v1/alerts/${alertId}`);
}

export function updateAlert(alertId: number, payload: AlertUpdate): Promise<AlertOut> {
  return request<AlertOut>(`/api/v1/alerts/${alertId}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function listNetworks(): Promise<NetworkOut[]> {
  return request<NetworkOut[]>("/api/v1/networks");
}

export function addNetwork(payload: NetworkCreate): Promise<NetworkOut> {
  return request<NetworkOut>("/api/v1/networks", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function deleteNetwork(networkId: number): Promise<void> {
  return request<void>(`/api/v1/networks/${networkId}`, {
    method: "DELETE",
  });
}

export function listUsers(): Promise<UserOut[]> {
  return request<UserOut[]>("/api/v1/users");
}

export function createUser(payload: UserCreate): Promise<UserOut> {
  return request<UserOut>("/api/v1/users", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function updateUser(userId: number, payload: UserUpdate): Promise<UserOut> {
  return request<UserOut>(`/api/v1/users/${userId}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}


