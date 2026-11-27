import Database from "better-sqlite3";
import path from "node:path";
import { mkdirSync } from "node:fs";
import { runMigrations } from "./migrations";

const databaseDirectory = path.resolve(__dirname, "../../../../data");
const databasePath =
  process.env.SQLITE_DATABASE_PATH ??
  path.join(databaseDirectory, "qro-sentinel.sqlite");

if (process.env.SQLITE_DATABASE_PATH === undefined) {
  mkdirSync(databaseDirectory, { recursive: true });
}

export const database = new Database(databasePath);

database.pragma("foreign_keys = ON");
runMigrations(database);
