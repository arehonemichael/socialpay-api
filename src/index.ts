import express from "express";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import pinoHttp from "pino-http";
import { z } from "zod";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { PrismaClient, GrantType } from "@prisma/client";

const app = express();
const prisma = new PrismaClient();

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "devsecret";
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "http://localhost:3000").split(",");

app.use(helmet());
app.use(cors({ origin: ALLOWED_ORIGINS, credentials: false }));
app.use(express.json());
app.use(pinoHttp());
app.use(rateLimit({ windowMs: 5 * 60 * 1000, max: 100 }));

function requireAdmin(req: any, res: any, next: any) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  try {
    const decoded = jwt.verify(token, JWT_SECRET) as any;
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ error: { code: "UNAUTHENTICATED", message: "Invalid token" } });
  }
}

app.get("/v1/grants", (_req, res) => {
  res.set("Cache-Control", "public, max-age=300");
  res.json({
    grants: [
      { key: "older_person", label: "Older Persons Grant" },
      { key: "disability", label: "Disability Grant" },
      { key: "children", label: "Children's Grant" },
      { key: "srd", label: "SRD Grant" },
    ],
  });
});

const listQuery = z.object({
  from: z.string().date().optional(),
  to: z.string().date().optional(),
  grantType: z.nativeEnum(GrantType).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
});
app.get("/v1/dates", async (req, res) => {
  const parsed = listQuery.safeParse(req.query);
  if (!parsed.success) return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: parsed.error.message } });
  const { from, to, grantType, limit } = parsed.data;
  const where: any = {};
  if (grantType) where.grantType = grantType;
  if (from || to) where.payDate = {};
  if (from) where.payDate.gte = new Date(from + "T00:00:00.000Z");
  if (to) where.payDate.lte = new Date(to + "T23:59:59.999Z");
  const rows = await prisma.paymentDate.findMany({ where, orderBy: { payDate: "asc" }, take: limit });
  res.set("Cache-Control", "public, max-age=300");
  res.json(rows.map(r => ({ id: r.id, grantType: r.grantType, dateISO: r.payDate.toISOString().slice(0,10), note: r.note ?? undefined })));
});

const nextQuery = z.object({ grantType: z.nativeEnum(GrantType).optional() });
app.get("/v1/dates/next", async (req, res) => {
  const parsed = nextQuery.safeParse(req.query);
  if (!parsed.success) return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: parsed.error.message } });
  const todayStart = new Date(new Date().toISOString().slice(0,10)+"T00:00:00.000Z");
  const where: any = { payDate: { gte: todayStart } };
  if (parsed.data.grantType) where.grantType = parsed.data.grantType;
  const row = await prisma.paymentDate.findFirst({ where, orderBy: { payDate: "asc" } });
  if (!row) return res.json(null);
  res.set("Cache-Control", "public, max-age=300");
  res.json({ id: row.id, grantType: row.grantType, dateISO: row.payDate.toISOString().slice(0,10), note: row.note ?? undefined });
});

const loginBody = z.object({ email: z.string().email(), password: z.string().min(6) });
app.post("/v1/admin/auth/login", async (req, res) => {
  const parsed = loginBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: parsed.error.message } });
  const ok = parsed.data.email === (process.env.ADMIN_EMAIL || "") &&
             bcrypt.compareSync(parsed.data.password, process.env.ADMIN_PASSWORD_HASH || "");
  if (!ok) return res.status(401).json({ error: { code: "INVALID_CREDENTIALS", message: "Bad email or password" } });
  const token = jwt.sign({ sub: parsed.data.email, role: "admin" }, JWT_SECRET, { expiresIn: "60m" });
  res.json({ token });
});

const upsertBody = z.object({ grantType: z.nativeEnum(GrantType), dateISO: z.string().regex(/^\d{4}-\d{2}-\d{2}$/), note: z.string().optional() });
app.post("/v1/admin/dates", requireAdmin, async (req, res) => {
  const parsed = upsertBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: parsed.error.message } });
  const payDate = new Date(parsed.data.dateISO + "T00:00:00.000Z");
  const row = await prisma.paymentDate.create({ data: { grantType: parsed.data.grantType, payDate, note: parsed.data.note } });
  res.json({ id: row.id, grantType: row.grantType, dateISO: row.payDate.toISOString().slice(0,10), note: row.note ?? undefined });
});

const patchBody = z.object({ grantType: z.nativeEnum(GrantType).optional(), dateISO: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(), note: z.string().optional() });
app.patch("/v1/admin/dates/:id", requireAdmin, async (req, res) => {
  const parsed = patchBody.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: parsed.error.message } });
  const data: any = {};
  if (parsed.data.grantType) data.grantType = parsed.data.grantType;
  if (parsed.data.dateISO) data.payDate = new Date(parsed.data.dateISO + "T00:00:00.000Z");
  if (parsed.data.note !== undefined) data.note = parsed.data.note;
  const row = await prisma.paymentDate.update({ where: { id: req.params.id }, data });
  res.json({ id: row.id, grantType: row.grantType, dateISO: row.payDate.toISOString().slice(0,10), note: row.note ?? undefined });
});

app.delete("/v1/admin/dates/:id", requireAdmin, async (req, res) => {
  await prisma.paymentDate.delete({ where: { id: req.params.id } });
  res.status(204).end();
});

app.listen(PORT, () => {
  console.log(`API on :${PORT}`);
});
