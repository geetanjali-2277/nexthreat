export type UserRole = "admin" | "viewer";

export type AlertSeverity = "info" | "low" | "medium" | "high" | "critical";

export type AlertStatus = "open" | "acknowledged" | "resolved";

export type AlertType = "suricata" | "port_scan" | "new_device";

export type ScanStatus = "queued" | "running" | "completed" | "failed";

export interface LoginCredentials {
  username: string;
  password: string;
}

export interface Token {
  access_token: string;
  token_type?: string;
  expires_in: number;
}

export interface UserOut {
  id: number;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface UserCreate {
  username: string;
  password: string;
  role?: UserRole;
}

export interface UserUpdate {
  role?: UserRole | null;
  is_active?: boolean | null;
}

export interface DayCount {
  date: string;
  count: number;
}

export interface ScanOut {
  id: number;
  target: string;
  profile: string;
  status: ScanStatus;
  error_message: string | null;
  hosts_found: number;
  new_devices: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanResultOut {
  port: number;
  protocol: string;
  state: string;
  service_name: string | null;
  product: string | null;
  version: string | null;
  ip_address: string;
}

export interface ScanDetail extends ScanOut {
  results: ScanResultOut[];
}

export interface ScanCreate {
  target: string;
  profile?: string;
}

export interface ScanPage {
  items: ScanOut[];
  total: number;
}

export interface DashboardSummary {
  devices_total: number;
  scans_total: number;
  open_alerts_total: number;
  open_alerts_by_severity: Record<string, number>;
  alerts_per_day: DayCount[];
  recent_scans: ScanOut[];
}

export interface DeviceOut {
  id: number;
  ip_address: string;
  mac_address: string | null;
  hostname: string | null;
  status: string;
  first_seen: string;
  last_seen: string;
}

export interface PortOut {
  port: number;
  protocol: string;
  state: string;
  service_name: string | null;
  product: string | null;
  version: string | null;
}

export interface DeviceDetail extends DeviceOut {
  ports: PortOut[];
}

export interface DevicePage {
  items: DeviceOut[];
  total: number;
}

export interface NetworkOut {
  id: number;
  cidr: string;
  label: string;
  asset_importance: string;
  created_at: string;
}

export interface NetworkCreate {
  cidr: string;
  label?: string;
}

export interface AlertOut {
  id: number;
  device_id: number | null;
  alert_type: AlertType | string;
  title: string;
  severity: AlertSeverity | string;
  status: AlertStatus;
  src_ip: string | null;
  dst_ip: string | null;
  evidence: Record<string, unknown>;
  hit_count: number;
  first_seen: string;
  last_seen: string;
}

export interface AlertPage {
  items: AlertOut[];
  total: number;
}

export interface AlertUpdate {
  status: AlertStatus;
}

export interface PaginationParams {
  page?: number;
  page_size?: number;
}

export interface DeviceListParams extends PaginationParams {
  q?: string | null;
}

export interface AlertListParams extends PaginationParams {
  severity?: AlertSeverity | null;
  status?: AlertStatus | null;
  alert_type?: AlertType | null;
}

export interface ValidationErrorItem {
  loc: Array<string | number>;
  msg: string;
  type: string;
}

