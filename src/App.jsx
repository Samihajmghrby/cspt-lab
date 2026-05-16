import { Routes, Route } from 'react-router-dom';
import { Topbar } from './components/layout/Topbar.jsx';
import { Sidebar } from './components/layout/Sidebar.jsx';
import { Home } from './pages/Home.jsx';
import { ScenarioDetail } from './pages/ScenarioDetail.jsx';
import { Reference } from './pages/Reference.jsx';

export default function App() {
  return (
    <div className="app-shell">
      <Topbar />
      <div className="main-content">
        <Sidebar />
        <main className="page-content">
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/scenario/:slug" element={<ScenarioDetail />} />
            <Route path="/reference" element={<Reference />} />
            <Route
              path="*"
              element={
                <div className="scenario-page">
                  <div className="error-page">
                    <div className="error-code">404</div>
                    <p>Page not found.</p>
                  </div>
                </div>
              }
            />
          </Routes>
        </main>
      </div>
    </div>
  );
}
