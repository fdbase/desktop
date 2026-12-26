declare global {
  interface Window {
    fdbaseShell?: Record<string, any>;
    fdbaseQuickCapture?: Record<string, any>;
    fdbaseChrome?: Record<string, any>;
  }
}

export {};
