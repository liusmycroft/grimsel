import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<
  { children: ReactNode; fallbackTitle?: string },
  ErrorBoundaryState
> {
  constructor(props: { children: ReactNode; fallbackTitle?: string }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || String(error),
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Keep diagnostic visible in console without crashing the whole page.
    console.error('[Grimsel ErrorBoundary]', error, info.componentStack);
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }
    return (
      <div
        role="alert"
        className="mx-auto my-8 max-w-xl rounded-lg border border-rose-300 bg-white p-6 shadow-sm"
      >
        <div className="flex items-center gap-2 text-sm font-semibold text-rose-800">
          <AlertTriangle className="h-5 w-5 text-rose-600" />
          {this.props.fallbackTitle || 'Grimsel 渲染异常'}
        </div>
        <p className="mt-2 rounded bg-rose-50 p-3 font-mono text-xs text-rose-900">
          {this.state.message}
        </p>
        <div className="mt-4 flex justify-end">
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            恢复控制台视图
          </button>
        </div>
      </div>
    );
  }
}
