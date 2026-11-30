import { Router } from "express";

export const router = Router();

router.get("/healthz", (_req, res) => res.json({ status: "ok" }));
router.get("/orders/:id", (req, res) => res.json({ id: Number(req.params.id) }));
