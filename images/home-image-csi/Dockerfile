FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS stubs
# CSI spec v1.9.0, pinned by checksum.
ADD --checksum=sha256:0b625eff0484fa61a1ddb06570a71c118e6af3b8f73e4d860f43d477412e4d55 \
    https://raw.githubusercontent.com/container-storage-interface/spec/v1.9.0/csi.proto /src/csi.proto
RUN pip install --no-cache-dir grpcio-tools==1.66.2 \
    && mkdir /out \
    && python -m grpc_tools.protoc -I /src --python_out=/out --grpc_python_out=/out /src/csi.proto

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# nsenter comes from util-linux in the base image. Every storage tool runs on
# the host through it, so the image needs none of them.
RUN pip install --no-cache-dir grpcio==1.66.2 protobuf==5.27.2
COPY --from=stubs /out/ /app/
COPY driver.py /app/
WORKDIR /app
ENTRYPOINT ["python", "/app/driver.py"]

LABEL org.opencontainers.image.source="https://github.com/scigetorg/sciget-cloud"
