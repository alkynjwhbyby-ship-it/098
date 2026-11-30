FROM eclipse-temurin:21-jre
WORKDIR /app
COPY Server.java index.html ./
ENV DATA_DIR=/data
VOLUME /data
CMD ["java", "Server.java"]
