FROM node:24-alpine
WORKDIR /app
COPY package.json server.mjs worker.mjs ./
COPY drizzle ./drizzle
EXPOSE 8080
CMD ["node","server.mjs"]
