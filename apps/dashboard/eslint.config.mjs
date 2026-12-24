import next from "eslint-config-next/core-web-vitals";
import ts from "eslint-config-next/typescript";

const config = [{ ignores: [".next", "next-env.d.ts", "src/components/ui", "playwright-report", "test-results"] }, ...next, ...ts];
export default config;
