import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, ProtectedRoute } from "./auth";
import { Layout } from "./components/Layout";
import { Alerts } from "./pages/Alerts";
import { Devices } from "./pages/Devices";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Scans } from "./pages/Scans";
import { Settings } from "./pages/Settings";

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />

          <Route element={<ProtectedRoute />}>
            <Route element={<Layout />}>
              <Route path="/" element={<Overview />} />
              <Route path="/devices" element={<Devices />} />
              <Route path="/scans" element={<Scans />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route
                path="/settings"
                element={
                  <ProtectedRoute adminOnly>
                    <Settings />
                  </ProtectedRoute>
                }
              />
            </Route>
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}

