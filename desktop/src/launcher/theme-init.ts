(() => {
  try {
    const pref = window.localStorage?.getItem("fdbase_shell_theme") || "system";
    const prefersDark =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
    const isDark = pref === "dark" || (pref !== "light" && prefersDark);
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    document.documentElement.classList.toggle("dark", isDark);
  } catch {
    // Fallback to media query in inline style.
  }
})();
