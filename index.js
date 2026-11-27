// REST API dla gry Breakout na micro:bit
// Endpointy:
//   GET  /api/health      - sprawdzenie, czy usługa i baza działają
//   GET  /api/scores/top  - ranking: najlepszy wynik każdego gracza
//   POST /api/scores      - zapis wyniku (wymaga klucza API i podpisu HMAC)

const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const { Pool } = require("pg");

// konfiguracja ze zmiennych środowiskowych (ustawiane na Render, nie w kodzie)
const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const API_KEY = process.env.API_KEY;
const HMAC_SECRET = process.env.HMAC_SECRET;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";

// maksymalna różnica czasu między bridge a serwerem (w sekundach)
const MAX_TIME_DIFF = 300;

// połączenie z bazą PostgreSQL (Neon), SSL wymuszone w adresie (sslmode=require)
const pool = new Pool({ connectionString: DATABASE_URL });

const app = express();

// Render działa za serwerem pośredniczącym (proxy) - potrzebne do poprawnego IP przy limicie żądań
app.set("trust proxy", 1);

// CORS - przeglądarka może pobierać dane tylko ze strony projektu
app.use(cors({ origin: ALLOWED_ORIGIN }));

// odczyt JSON, dodatkowo zapamiętanie surowej treści żądania do sprawdzenia podpisu HMAC
app.use(express.json({
    limit: "1kb",
    verify: function (req, res, buf) {
        req.rawBody = buf.toString();
    }
}));

// ogólny limit: 100 żądań na minutę z jednego adresu IP
const generalLimiter = rateLimit({ windowMs: 60 * 1000, limit: 100 });

// limit dla zapisu wyników: 20 żądań na minutę z jednego adresu IP
const postLimiter = rateLimit({ windowMs: 60 * 1000, limit: 20 });

app.use(generalLimiter);

// porównanie dwóch tekstów odporne na ataki czasowe
function safeEqual(a, b) {
    const bufA = Buffer.from(String(a));
    const bufB = Buffer.from(String(b));
    if (bufA.length !== bufB.length) {
        return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
}

// podpisy już użyte - ochrona przed ponownym wysłaniem tego samego żądania
const usedSignatures = new Map();

// sprawdzenie klucza API, znacznika czasu i podpisu HMAC
function checkSecurity(req, res, next) {
    const apiKey = req.get("x-api-key");
    const timestamp = req.get("x-timestamp");
    const signature = req.get("x-signature");

    // brak kluczy na serwerze - zapis wyników zablokowany
    if (!API_KEY || !HMAC_SECRET) {
        return res.status(500).json({ error: "Serwer nie ma skonfigurowanych kluczy" });
    }

    if (!apiKey || !timestamp || !signature) {
        return res.status(401).json({ error: "Brak nagłówków zabezpieczeń" });
    }

    if (!safeEqual(apiKey, API_KEY)) {
        return res.status(401).json({ error: "Niepoprawny klucz API" });
    }

    // znacznik czasu w sekundach, nie może być starszy niż MAX_TIME_DIFF
    const now = Math.floor(Date.now() / 1000);
    if (!/^\d+$/.test(timestamp) || Math.abs(now - Number(timestamp)) > MAX_TIME_DIFF) {
        return res.status(401).json({ error: "Niepoprawny lub przeterminowany znacznik czasu" });
    }

    // podpis = HMAC-SHA256 z tekstu "znacznik_czasu.treść_żądania"
    const expected = crypto
        .createHmac("sha256", HMAC_SECRET)
        .update(timestamp + "." + (req.rawBody || ""))
        .digest("hex");

    if (!safeEqual(signature, expected)) {
        return res.status(401).json({ error: "Niepoprawny podpis" });
    }

    // usunięcie starych podpisów z pamięci
    for (const [sig, time] of usedSignatures) {
        if (now - time > MAX_TIME_DIFF) {
            usedSignatures.delete(sig);
        }
    }

    if (usedSignatures.has(signature)) {
        return res.status(401).json({ error: "Żądanie zostało już użyte" });
    }
    usedSignatures.set(signature, now);

    next();
}

// sprawdzenie, czy wartość jest liczbą całkowitą z podanego zakresu
function isIntInRange(value, min, max) {
    return Number.isInteger(value) && value >= min && value <= max;
}

// GET /api/health
app.get("/api/health", async function (req, res) {
    try {
        await pool.query("SELECT 1");
        res.json({ status: "ok", database: "ok", time: new Date().toISOString() });
    } catch (err) {
        console.error(err);
        res.status(500).json({ status: "error", database: "error" });
    }
});

// GET /api/scores/top?limit=10
app.get("/api/scores/top", async function (req, res) {
    let limit = 10;
    if (req.query.limit !== undefined) {
        limit = Number(req.query.limit);
        if (!isIntInRange(limit, 1, 50)) {
            return res.status(400).json({ error: "Parametr limit musi być liczbą całkowitą od 1 do 50" });
        }
    }

    try {
        const result = await pool.query(
            `SELECT player_id, MAX(score) AS best_score, COUNT(*) AS games
             FROM scores
             GROUP BY player_id
             ORDER BY best_score DESC, player_id
             LIMIT $1`,
            [limit]
        );

        // zamiana wierszy z bazy na format odpowiedzi API
        const ranking = result.rows.map(function (row, index) {
            return {
                position: index + 1,
                playerId: row.player_id,
                bestScore: row.best_score,
                games: Number(row.games)
            };
        });

        res.json(ranking);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Błąd serwera" });
    }
});

// POST /api/scores
app.post("/api/scores", postLimiter, checkSecurity, async function (req, res) {
    const body = req.body || {};
    const playerId = body.playerId;
    const score = body.score;

    // walidacja danych
    if (!isIntInRange(playerId, 1, 99)) {
        return res.status(400).json({ error: "playerId musi być liczbą całkowitą od 1 do 99" });
    }
    if (!isIntInRange(score, 0, 10000)) {
        return res.status(400).json({ error: "score musi być liczbą całkowitą od 0 do 10000" });
    }

    try {
        // zapytanie z parametrami - ochrona przed SQL injection
        const result = await pool.query(
            "INSERT INTO scores (player_id, score) VALUES ($1, $2) RETURNING id, player_id, score, created_at",
            [playerId, score]
        );
        const row = result.rows[0];

        res.status(201).json({
            id: row.id,
            playerId: row.player_id,
            score: row.score,
            createdAt: row.created_at
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Błąd serwera" });
    }
});

// nieznany adres
app.use(function (req, res) {
    res.status(404).json({ error: "Nie znaleziono" });
});

// niepoprawny JSON w treści żądania i inne błędy
app.use(function (err, req, res, next) {
    if (err.type === "entity.parse.failed") {
        return res.status(400).json({ error: "Niepoprawny format JSON" });
    }
    console.error(err);
    res.status(500).json({ error: "Błąd serwera" });
});

app.listen(PORT, function () {
    console.log("API działa na porcie " + PORT);
});