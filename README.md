# Moving Target Defense System

This project implements a multi-layer Moving Target Defense (MTD) architecture using Software Defined Networking (SDN). It combines network-layer, transport-layer, and temporal mutation techniques to increase the difficulty of network reconnaissance.

## System Overview

The system operates by dynamically changing network configurations to invalidate an attacker's knowledge of the target infrastructure. It consists of three primary defense mechanisms:

1.  **IP Address Mutation (Network Layer)**:
    Protected hosts are assigned Virtual IPs (VIPs). The SDN controller translates these to Real IPs (RIPs) transparently. The VIPs are rotated periodically or based on threat detection.

2.  **Port Rotation (Transport Layer)**:
    Service ports (e.g., SSH, HTTP) are mapped to random virtual ports. The controller intercepts traffic and translates the destination port before forwarding it to the host.

3.  **Randomized Mutation Intervals (Temporal Layer)**:
    Instead of fixed timers, the mutation cycles are determined by a chaotic algorithm (Logistic Map). This prevents attackers from predicting the exact time of the next configuration change.

## Architecture

```mermaid
graph TD
    subgraph Control Plane
        C[SDN Controller] -->|OpenFlow| S[Open vSwitch]
        Logic[Logic Engine] -->|Update Flow Rules| C
        AI[AI Module] -->|Trigger Mutation| Logic
    end

    subgraph Data Plane
        S --> H1[Host 1]
        S --> H2[Host 2]
        S --> H3[Host 3]
    end

    subgraph Defense Layers
        AI -->|Time| Chaos[Chaotic Clock]
        Logic -->|Space| IP[IP Mutation]
        Logic -->|State| PORT[Port Rotation]
    end

    classDef component fill:#f9f,stroke:#333,stroke-width:2px;
    class C,Logic,AI component;
```

The system is modular and runs within a Docker container.

*   **Controller**: A Ryu-based SDN controller that manages OpenFlow switches.
*   **Logic Engine**: Handles the mathematical mappings for IPs and Ports.
*   **AI Module**: Contains the threat analyzer and the temporal chaos generator.
*   **Topology**: A Mininet script for simulating the network environment.

## Usage

### Prerequisites
*   Docker
*   Docker Compose

### Running the Application

1.  Build the Docker image:
    ```bash
    docker-compose build
    ```

2.  Start the container:
    ```bash
    docker-compose up -d
    ```

3.  View logs to see mutations in action:
    ```bash
    docker logs mtd-controller
    ```

### Configuration

Configuration parameters such as the virtual IP pool, mutation intervals, and protected ports can be modified in `config/settings.py`.

## License

MIT License.
