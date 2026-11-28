// @ts-check
import { appRoot } from "@prisma/composer";
import haoNodeService from "./service.mjs";

export default appRoot("natural-ebony-orangutan", ({ provision }) => {
  provision(haoNodeService, { id: "haonode" });
});
