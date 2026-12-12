FROM alpine:3.20
WORKDIR /app
RUN mkdir -p /data
COPY ale-tunnel /usr/local/bin/ale-tunnel
COPY app/templates ./app/templates
COPY app/static ./app/static
VOLUME ["/data"]
EXPOSE 8000
CMD ["ale-tunnel"]
