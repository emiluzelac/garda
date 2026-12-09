import { Component, type ReactNode, StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import './styles.css';

class Boundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <main className="g-gate">
        <section className="g-panel g-gate-card" data-state="problem">
          <header className="g-panel-h">
            <h1 className="g-ptitle">Garda stopped</h1>
          </header>
          <p className="g-hint">Something in the page failed: {this.state.error.message}</p>
          <button type="button" className="g-btn" onClick={() => location.reload()}>
            Reload
          </button>
        </section>
      </main>
    );
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Boundary>
      <App />
    </Boundary>
  </StrictMode>
);
