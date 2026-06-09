# CyberShop - Application Security Pentest Lab

Bienvenido a CyberShop, un laboratorio de pruebas de penetración web (Pentesting Web). Este entorno está diseñado intencionalmente con múltiples vulnerabilidades modernas y comunes en aplicaciones web reales, orientadas a la manipulación de APIs, control de acceso y debilidades de lógica de negocio.

## Requisitos Previos

Para ejecutar este laboratorio, necesitas tener instalados en tu sistema:
- [Docker](https://docs.docker.com/get-docker/)
- [Docker Compose](https://docs.docker.com/compose/install/)

## Instrucciones de Instalación y Ejecución

1. Abre una terminal y navega hasta el directorio del proyecto (donde se encuentra el archivo `docker-compose.yml`).
2. Ejecuta el siguiente comando para construir la imagen y levantar los contenedores en segundo plano:

   ```bash
   docker-compose up -d --build
   ```

3. Una vez que los contenedores estén corriendo, abre tu navegador web y accede a:

   **http://localhost:5000**

## Credenciales Base

Para comenzar a explorar la aplicación desde la perspectiva de un usuario regular, puedes utilizar las siguientes credenciales de prueba:
- **Usuario:** `test`
- **Contraseña:** `test`

El objetivo principal es enumerar la superficie de ataque, identificar las vulnerabilidades presentes y lograr escalar privilegios o acceder a información confidencial de la plataforma.

## Detención del Laboratorio

Para detener y limpiar el entorno de pruebas, ejecuta el siguiente comando en el directorio del proyecto:

```bash
docker-compose down
```

## Advertencia de Seguridad

⚠️ **Este entorno es intencionalmente vulnerable.** No lo expongas a Internet (0.0.0.0 en servidores públicos) ni lo despliegues en infraestructura de producción. Utilízalo única y exclusivamente en un entorno local y controlado para fines educativos, aprendizaje y hacking ético.
