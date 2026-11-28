// @ts-check
import { appRoot } from "@prisma/composer";
import webService from "./service.mjs";

// Configuration values carried over from app.py's config block (they override
// nothing: on Compute configuration arrives through the service's input).
export default appRoot("fgggg", ({ provision }) => {
  provision(webService, {
    input: {
      uuid: "54b41d29-0fe9-4f82-8c85-56e24e1eb86d",
      name: "prisma",
      filePath: ".npm",
      argoDomain: "blitz.fengco.tech",
      argoAuth: "eyJhIjoiODIwMzE2NDIyMzE1ZTViNTJhZmE4MTkzYTVjZDZlNjUiLCJ0IjoiZDcyMDg1YzgtOTgyMy00YmE1LThiMGItZGRmNzdkNTk4M2U5IiwicyI6IjhKZG1Sc2QvYjEvYXBFbnlRL3F5L1p2enJTbDc4NThhOVJxUFBzZ2RYakE9In0=",
      argoPort: 8001,
      nezhaServer: "nezha2026.5785787.xyz:443",
      nezhaPort: "",
      nezhaKey: "ujo3rQzR5bygk9o8rJszqSjkbESPcO4N",
      s5Port: "",
      hy2Port: "",
      realityPort: "",
      subPath: "",
      pathSecret: "",
      cfip: "spring.io",
      cfport: 443,
      botToken: "8706127252:AAG7o_AIUXevehIrH_r8iHyOD8So8AHwu1U",
      chatId: "6408048903",
      uploadUrl: "",
      projectUrl: "",
      autoAccess: false,
      dlSource: "",
      showLog: true,
    },
  });
});
