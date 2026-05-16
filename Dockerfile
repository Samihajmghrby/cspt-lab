# ============================================================
# React CSPT Research Lab - Dockerfile
# Multi-stage build: builder + minimal Nginx server
# ============================================================

# Stage 1: Build
FROM node:20-alpine AS builder

WORKDIR /app

# Copy dependency manifests first to leverage Docker layer cache.
COPY package.json package-lock.json* ./

RUN npm ci --prefer-offline

# Copy source.
COPY . .

# Build the production bundle.
RUN npm run build

# Stage 2: Serve with Nginx
FROM nginx:1.25-alpine

# Remove the default Nginx configuration.
RUN rm /etc/nginx/conf.d/default.conf

# Copy the custom Nginx config.
COPY nginx.conf /etc/nginx/conf.d/app.conf

# Copy the built assets from the builder stage.
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
