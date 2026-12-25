FROM mcr.microsoft.com/playwright:v1.66.1-noble
WORKDIR /e2e
COPY e2e/package.json e2e/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY e2e/ ./
CMD ["npx", "playwright", "test"]
