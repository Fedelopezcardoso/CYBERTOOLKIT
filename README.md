# 🛡️ CYBERTOOLKIT v2.0 // Security Assessment & Recon Suite

Una suite integral de herramientas de ciberseguridad, análisis de red y criptografía cifrada diseñada con estética **Cyberpunk / Neon (Azul Neón `#00a8ff` y Celeste `#00f3ff`)**, optimizada para desplegarse **100% de forma estática en GitHub Pages** sin necesidad de servidores backend.

---

## ⚡ Módulos y Características

### 1. 🌐 DNS & NSLOOKUP (Motor DoH con Barrido Multi-DNS GSLB)
- Peticiones HTTPS cifradas a proveedores DoH (**Cloudflare, Google, Quad9, AdGuard** o personalizado).
- **Independiente de VPN**: Permite consultar registros públicos o específicos sin desconectar la VPN corporativa.
- **Detección GSLB & WAF**: Identifica automáticamente balanceadores con TTL ultracorto y permite realizar un **Barrido Multi-DNS** simultáneo para descubrir todas las IPs del pool.
- **Acciones Rápidas 1-Clic**: Permite copiar e iniciar escaneo de puertos o geolocalización de cualquier IP resuelta.

### 2. 📡 Escáner de Puertos Web (Client-Side Probe)
- Sonda de tiempos HTTP/HTTPS asíncrona basada en `fetch()` y `AbortController`.
- Clasificación precisa de estado: **ABIERTO** (Respuesta TCP/CORS), **CERRADO** (Rechazo TCP RST) y **FILTRADO** (Timeout de Firewall).
- Preajustes para servicios comunes y bases de datos (`80`, `443`, `8080`, `8443`, `3000`, `5000`, `8000`, `21`, `22`, `3306`, `5432`, `27017`, `6379`, `1433`).

### 3. 🗺️ Geolocalización IP & Inteligencia ASN
- Datos geográficos detallados (País, Ciudad, ISP, ASN, Zona Horaria y Coordenadas).
- **Mapa Interactivo Oscuro** integrado con `Leaflet.js` y marcador neón personalizado.

### 4. 🔐 Web Crypto API Studio (AES-256-GCM & SHA-256/512)
- **Cifrado/Descifrado AES-256-GCM**: Cifrado simétrico real en el navegador usando derivación de clave PBKDF2.
- **Hashing SHA-256 & SHA-512**: Generación instantánea de firmas digitales e integridad de texto.

### 5. 🔑 Password Entropy & Security Vault
- Calculadora de **entropía en bits** y tiempo estimado de crackeo por fuerza bruta en GPU.
- Generador cibernético de contraseñas de alta seguridad con **CSPRNG** (`window.crypto.getRandomValues`).

### 6. 🚨 CVE & Threat Intelligence Finder
- Búsqueda de vulnerabilidades globales en tiempo real conectada a la API de **CIRCL CVE**.
- Muestra el código CVE, descripción del fallo y clasificación de severidad **CVSS v3.1** (Bajo, Medio, Alto, Crítico).

### 7. 🧩 Incident Response Playbooks
- Checklists interactivos de respuesta rápida ante incidentes de **Ransomware** y **Phishing / Compromiso de Credenciales**.

### 💻 Consola de Eventos / Terminal Logs
- Footer estilo consola Hacker con registro en tiempo real de todas las operaciones del sistema.

---

## 🚀 Despliegue en GitHub Pages (3 Pasos)

1. **Crear repositorio en GitHub**:
   Crea un nuevo repositorio público en GitHub llamado `cyber-toolkit`.

2. **Subir los archivos**:
   ```bash
   git init
   git add .
   git commit -m "CyberToolkit v2.0 Complete Suite"
   git branch -M main
   git remote add origin https://github.com/TU-USUARIO/cyber-toolkit.git
   git push -u origin main
   ```

3. **Activar GitHub Pages**:
   - Ve a **Settings** > **Pages** en tu repositorio de GitHub.
   - En **Source**, selecciona `main` branch y `/ (root)`.
   - ¡Tu suite estará en vivo en `https://TU-USUARIO.github.io/cyber-toolkit/`!
