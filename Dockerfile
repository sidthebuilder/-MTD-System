FROM python:3.9-slim

# Install system-level dependencies needed by Python crypto/networking libs
RUN apt-get update && apt-get install -y \
    gcc \
    libffi-dev \
    libssl-dev \
    iproute2 \
    iputils-ping \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps from requirements.txt for better layer caching.
# If only source code changes, Docker reuses this cached layer.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . /app

ENV PYTHONPATH=/app

# Expose OpenFlow ports and the Ryu REST API
EXPOSE 6633 6653 8080

# NOTE: The Mininet topology (src/topology/mininet_topo.py) requires a Linux
# host with Mininet installed and kernel-level network namespaces. It cannot
# run inside this container. Run it separately on a Mininet-enabled VM
# pointed at this container's IP on port 6633.

CMD ["ryu-manager", "--verbose", "src/controller/mtd_controller.py"]
