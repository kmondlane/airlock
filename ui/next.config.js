/**
 * Run `build` or `dev` with `SKIP_ENV_VALIDATION` to skip env validation. This is especially useful
 * for Docker builds.
 */
import "./src/env.js";

/** @type {import("next").NextConfig} */
const config = {
  // the dev badge sits on top of the sidebar's service status
  devIndicators: false,
  // `next dev` would otherwise write an untracked AGENTS.md here on every start
  agentRules: false,
  experimental: { agentUpgrade: false },
};

export default config;
