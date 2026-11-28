// @ts-check
import node from "@prisma/composer/node";
import { compute } from "@prisma/composer-prisma-cloud";
import { field } from "@prisma/composer/arktype";
import { type } from "arktype";

// One field per value of the original app.py config block. `projectUrl` is
// wrapped with field() so it could also carry a value that is only known at
// boot (a platform variable or service origin).
const input = type({
  uuid: "string",
  name: "string",
  filePath: "string",
  argoDomain: "string",
  argoAuth: "string",
  argoPort: "number",
  nezhaServer: "string",
  nezhaPort: "string",
  nezhaKey: "string",
  s5Port: "string",
  hy2Port: "string",
  realityPort: "string",
  subPath: "string",
  pathSecret: "string",
  cfip: "string",
  cfport: "number",
  botToken: "string",
  chatId: "string",
  uploadUrl: "string",
  projectUrl: field(type("string")),
  autoAccess: "boolean",
  dlSource: "string",
  showLog: "boolean",
});

export default compute({
  name: "web",
  deps: {},
  input,
  build: node({ module: import.meta.url, dir: "./dist", entry: "./server.mjs", dependencies: "external" }),
});
