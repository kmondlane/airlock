import { existsSync, statSync } from "node:fs";
import { TRPCError } from "@trpc/server";
import { z } from "zod";

import { readSettings, settingsSchema, writeSettings } from "~/server/airlock/config";
import {
  ingest,
  ollamaSetLoaded,
  ollamaStatus,
  proxyLogs,
  proxyStatus,
  startProxy,
  stopProxy,
} from "~/server/airlock/control";
import { acknowledge, ledgerSummary, readAudit, readEvents, readShared } from "~/server/airlock/data";
import { CONFIG_PATH, HOME, REPO_ROOT } from "~/server/airlock/paths";
import { createTRPCRouter, publicProcedure } from "~/server/api/trpc";

const PORT = Number(process.env.AIRLOCK_PORT ?? 8787);

function fail(e: unknown): never {
  throw new TRPCError({ code: "BAD_REQUEST", message: (e as Error).message });
}

export const airlockRouter = createTRPCRouter({
  status: publicProcedure.query(async () => {
    const [proxy, ollama] = await Promise.all([proxyStatus(PORT), ollamaStatus()]);
    const { settings, error: configError } = readSettings();
    // saved config the running proxy hasn't loaded yet: known for a proxy we started, unknown otherwise
    let pendingRestart: boolean | null = false;
    if (proxy.up) {
      const mtime = existsSync(CONFIG_PATH) ? statSync(CONFIG_PATH).mtimeMs : 0;
      pendingRestart = proxy.managed && proxy.startedAt ? mtime > proxy.startedAt * 1000 : null;
    }
    return {
      proxy,
      pendingRestart,
      ollama,
      policy: {
        failClosed: settings.fail_closed,
        onCross: settings.on_cross_identity,
        localModel: settings.local_model.enabled,
        allowImages: settings.allow_images,
      },
      // when set, the policy above is the default one, not what the proxy reads
      configError,
      home: HOME,
      configPath: CONFIG_PATH,
      root: REPO_ROOT,
      launcher: process.platform === "win32" ? "bin\\airlock.cmd" : "bin/airlock",
      unacknowledged: readEvents().filter((e) => !e.acknowledged).length,
    };
  }),

  overview: publicProcedure.query(() => {
    const audit = readAudit();
    const now = Date.now() / 1000;
    const day = audit.filter((e) => e.ts >= now - 86_400);
    const hours = Array.from({ length: 24 }, (_, i) => ({ start: Math.floor(now / 3600) * 3600 - (23 - i) * 3600, sent: 0, blocked: 0 }));
    const byType: Record<string, number> = {};
    const byIdentity: Record<string, { sent: number; blocked: number }> = {};
    for (const e of day) {
      const h = hours.find((x) => e.ts >= x.start && e.ts < x.start + 3600);
      if (h) e.blocked ? h.blocked++ : h.sent++;
      for (const [t, n] of Object.entries(e.redacted)) byType[t] = (byType[t] ?? 0) + n;
      const b = (byIdentity[e.identity] ??= { sent: 0, blocked: 0 });
      e.blocked ? b.blocked++ : b.sent++;
    }
    const events = readEvents();
    return {
      totals: {
        requests: day.length,
        blocked: day.filter((e) => e.blocked).length,
        masked: Object.values(byType).reduce((a, b) => a + b, 0),
        crossings: events.filter((e) => e.ts >= now - 86_400).length,
        allTime: audit.length,
      },
      hours,
      byType: Object.entries(byType).sort((a, b) => b[1] - a[1]),
      byIdentity,
      recent: audit.slice(0, 8),
      crossings: events.slice(0, 5),
      ledger: ledgerSummary(),
      lastRequestAt: audit[0]?.ts ?? null,
    };
  }),

  requests: publicProcedure
    .input(
      z.object({
        identity: z.string().optional(),
        outcome: z.enum(["all", "sent", "blocked"]).default("all"),
        type: z.string().optional(),
        limit: z.number().int().min(1).max(500).default(100),
      }),
    )
    .query(({ input }) => {
      const all = readAudit();
      const rows = all.filter(
        (e) =>
          (!input.identity || e.identity === input.identity) &&
          (input.outcome === "all" || (input.outcome === "blocked") === Boolean(e.blocked)) &&
          (!input.type || (e.redacted[input.type] ?? 0) > 0),
      );
      return {
        rows: rows.slice(0, input.limit),
        matched: rows.length,
        total: all.length,
        identities: [...new Set(all.map((e) => e.identity))].sort(),
        types: [...new Set(all.flatMap((e) => Object.keys(e.redacted)))].sort(),
      };
    }),

  crossings: publicProcedure.query(() => ({ events: readEvents(), shared: readShared() })),

  acknowledge: publicProcedure.input(z.object({ ids: z.array(z.string()).min(1) })).mutation(({ input }) => {
    acknowledge(input.ids);
    return { ok: true };
  }),

  settings: publicProcedure.query(() => readSettings()),

  saveSettings: publicProcedure.input(settingsSchema).mutation(({ input }) => {
    try {
      writeSettings(input);
    } catch (e) {
      fail(e);
    }
    return readSettings();
  }),

  proxyLog: publicProcedure
    .input(z.object({ source: z.enum(["dashboard", "run"]).optional() }))
    .query(({ input }) => proxyLogs(input.source)),

  startProxy: publicProcedure
    .input(z.object({ upstream: z.string().url().default("https://api.anthropic.com") }))
    .mutation(async ({ input }) => {
      try {
        return await startProxy(PORT, input.upstream);
      } catch (e) {
        fail(e);
      }
    }),

  stopProxy: publicProcedure.mutation(async () => {
    try {
      return await stopProxy();
    } catch (e) {
      fail(e);
    }
  }),

  restartProxy: publicProcedure.mutation(async () => {
    try {
      const prev = await proxyStatus(PORT);
      await stopProxy();
      return await startProxy(PORT, prev.upstream ?? "https://api.anthropic.com");
    } catch (e) {
      fail(e);
    }
  }),

  setModelLoaded: publicProcedure
    .input(z.object({ model: z.string().min(1), load: z.boolean() }))
    .mutation(async ({ input }) => {
      try {
        return await ollamaSetLoaded(input.model, input.load);
      } catch (e) {
        fail(e);
      }
    }),

  ingest: publicProcedure
    .input(
      z.object({
        identity: z.string().min(1),
        source: z.string().trim().min(1).max(40),
        llm: z.boolean().default(false),
        files: z
          .array(z.object({ name: z.string().min(1).max(200), text: z.string().max(5_000_000) }))
          .min(1)
          .max(50),
      }),
    )
    .mutation(async ({ input }) => {
      try {
        return { output: await ingest(input.identity, input.source, input.files, input.llm) };
      } catch (e) {
        fail(e);
      }
    }),
});
