import type { NextConfig } from "next";

// Plain files in web/out. The Python engine serves them, so there is no Node server to run.
const config: NextConfig = { output: "export", devIndicators: false };

export default config;
