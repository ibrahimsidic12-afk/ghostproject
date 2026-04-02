import express, { Request, Response, NextFunction } from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";
import rateLimit from "express-rate-limit";
import admin from "firebase-admin";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = 3000;

  console.log(`Starting server in ${process.env.NODE_ENV || 'development'} mode`);

  app.use(express.json());

  // Initialize Firebase Admin SDK if not already initialized.
  try {
    if (!admin.apps.length) {
      if (process.env.FIREBASE_SERVICE_ACCOUNT) {
        // Expect a base64-encoded JSON service account or raw JSON
        let sa = process.env.FIREBASE_SERVICE_ACCOUNT || "";
        try {
          sa = Buffer.from(sa, 'base64').toString('utf8');
        } catch (e) {
          // if not base64, keep as-is
        }
        const serviceAccount = JSON.parse(sa);
        admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
      } else {
        // Fallback to application default credentials
        admin.initializeApp();
      }
    }
  } catch (e) {
    console.error('Failed to initialize Firebase Admin:', e);
  }

  // Global rate limiter: 100 requests per 15 minutes per IP
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (_req, res) => res.status(429).json({ error: 'Too many requests' }),
  });
  app.use(limiter);

  // Verify Firebase ID token for protected routes
  async function verifyTokenMiddleware(req: Request, res: Response, next: NextFunction) {
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const idToken = auth.split(' ')[1];
    try {
      const decoded = await admin.auth().verifyIdToken(idToken);
      // Check expiration (exp is in seconds)
      if (decoded.exp && decoded.exp * 1000 < Date.now()) {
        return res.status(401).json({ error: 'Token expired' });
      }
      // Attach minimal user info to request
      (req as any).user = { uid: decoded.uid, email: decoded.email, email_verified: decoded.email_verified };
      next();
    } catch (e) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
  }

  // Apply token verification globally, but allow static assets and dev middleware to remain public.
  app.use((req: Request, res: Response, next: NextFunction) => {
    // In dev, allow common static asset GETs to pass through without auth
    if (process.env.NODE_ENV !== 'production' && req.method === 'GET') {
      const p = req.path || '';
      if (p === '/' || p === '/index.html' || p.startsWith('/assets') || p.endsWith('.js') || p.endsWith('.css') || p.endsWith('.map')) {
        return next();
      }
    }

    // Allow health checks or explicit public endpoints
    if (req.path && (req.path.startsWith('/.well-known') || req.path.startsWith('/public') || req.path.startsWith('/health'))) {
      return next();
    }

    // Otherwise require token
    return verifyTokenMiddleware(req, res, next);
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
    
    // Ensure SPA fallback in dev mode if vite middleware doesn't handle some cases
    app.get('*all', async (req, res, next) => {
      const url = req.originalUrl;
      try {
        let template = await vite.transformIndexHtml(url, '');
        res.status(200).set({ 'Content-Type': 'text/html' }).end(template);
      } catch (e) {
        vite.ssrFixStacktrace(e as Error);
        next(e);
      }
    });
  } else {
    const distPath = path.join(__dirname, "dist");
    app.use(express.static(distPath));
    
    // Catch-all route for SPA fallback
    app.get('*all', (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });

  // Generic error handler (do not leak internal details)
  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Internal error:', err && err.stack ? err.stack : err);
    res.status(500).json({ error: 'Operation failed' });
  });
}

startServer();
