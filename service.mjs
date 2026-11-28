// @ts-check
import node from "@prisma/composer/node";
import { compute } from "@prisma/composer-prisma-cloud";

export default compute({
  name: "hao-node",
  deps: {},
  build: node({ module: import.meta.url, entry: "index.js", dependencies: "external" }),
});
