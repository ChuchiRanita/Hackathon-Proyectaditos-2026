import express from "express";
import cors from "cors";
import { errorHandler } from "./middleware/error-handler";
import { healthRouter } from "./routes/health";
import { sitesRouter } from "./routes/sites";
import { analizadorRouter } from "./routes/analizador";

export const app = express();

app.disable("x-powered-by");

app.use(
  cors({
    origin: "http://localhost:5173",
  })
);

app.use(express.json({ limit: "10mb" }));

app.use("/api/health", healthRouter);
app.use("/api/sites", sitesRouter);
app.use("/api/analizar", analizadorRouter);

app.use((_request, response) => {
  response.status(404).json({ error: "Ruta no encontrada." });
});

app.use(errorHandler);