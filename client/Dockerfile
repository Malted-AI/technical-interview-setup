FROM node:22-slim
WORKDIR /app

# Apply Debian security updates and refresh the npm bundled with the base
# image (its own dependencies carry known CVEs the image has not caught up on).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g npm@11.21.3 \
    && npm cache clean --force

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

CMD ["npm", "run", "dev"]
