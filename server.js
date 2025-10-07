import express from "express";
import mysql from "mysql2";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// 🔧 Configuración de conexión MySQL
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "", // agrega tu contraseña si tienes
  database: "fitconnect",
});

// ✅ Conexión a la base de datos
db.connect((err) => {
  if (err) {
    console.error("❌ Error al conectar a la base de datos:", err);
  } else {
    console.log("✅ Conexión exitosa a MySQL");
  }
});

// 🌐 Endpoint de prueba
app.get("/", (req, res) => {
  res.send("🚀 API FitConnect funcionando correctamente");
});

// 👤 Obtener todos los usuarios
app.get("/api/usuarios", (req, res) => {
  db.query("SELECT id_usuario AS id, nombre, correo_electronico AS email FROM usuarios", (err, data) => {
    if (err) {
      console.error("❌ Error SQL:", err);
      return res.status(500).json({ error: "Error al obtener usuarios", details: err });
    }
    return res.json(data);
  });
});

// 📝 Registrar usuario
app.post("/api/register", async (req, res) => {
  const { nombre, email, password, id_objetivo } = req.body;

  if (!nombre || !email || !password || !id_objetivo) {
    return res.status(400).json({ error: "Todos los campos son obligatorios" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO usuarios (nombre, correo_electronico, contrasena, id_objetivo) VALUES (?, ?, ?, ?)",
    [nombre, email, hashedPassword, id_objetivo],
    (err) => {
      if (err) {
        console.error("❌ Error al registrar usuario:", err);
        return res.status(500).json({ error: "Error al registrar usuario" });
      }
      res.status(201).json({ message: "Usuario registrado con éxito" });
    }
  );
});

// 🔑 Iniciar sesión
app.post("/api/login", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM usuarios WHERE correo_electronico = ?", [email], async (err, results) => {
    if (err) return res.status(500).json({ error: "Error en el servidor" });
    if (results.length === 0) return res.status(401).json({ error: "Usuario no encontrado" });

    const user = results[0];
    const isMatch = await bcrypt.compare(password, user.contrasena);

    if (!isMatch) return res.status(401).json({ error: "Contraseña incorrecta" });

    // Crear token JWT
    const token = jwt.sign(
      { id: user.id_usuario, email: user.correo_electronico },
      process.env.JWT_SECRET || "clave_secreta",
      { expiresIn: "1h" }
    );

    res.json({ message: "Inicio de sesión exitoso", token });
  });
});

// 🧩 Middleware para verificar token
function verificarToken(req, res, next) {
  const token = req.headers["authorization"]?.split(" ")[1];
  if (!token) {
    return res.status(403).json({ error: "Token requerido" });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "clave_secreta");
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "Token inválido o expirado" });
  }
}

// 🔐 Ruta protegida: Dashboard
app.get("/api/dashboard", verificarToken, (req, res) => {
  res.json({
    mensaje: `Bienvenido al Dashboard, ${req.user.email}`,
  });
});

// 🚀 Iniciar servidor
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Servidor corriendo en http://localhost:${PORT}`));
