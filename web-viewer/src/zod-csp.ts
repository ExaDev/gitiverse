// Configure Zod for strict Content-Security-Policy environments (`script-src 'self'` without `'unsafe-eval'`) before `wire-mesh-core` evaluates module-level `z.object(...)` schemas that otherwise probe `new Function("")`.
const zodGlobal = globalThis as { __zod_globalConfig?: { jitless?: boolean } };
zodGlobal.__zod_globalConfig = {
  ...zodGlobal.__zod_globalConfig,
  jitless: true,
};
