# 纯渗透研究指挥官镜像：工具集中安装，复用单一模型运行时。
FROM node:24.22.3-bookworm-slim AS node_runtime

FROM kalilinux/kali-rolling:latest
ARG WITH_GHIDRA=1

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/home/agent/.local/bin:/usr/local/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    SAPPER_ROOT=/work/runs \
    SAPPER_LIB_DIR=/opt/sapper/lib \
    SAPPER_PENTEST_TEMPLATES=/opt/sapper/templates/pentest \
    REA_GHIDRA_CHECKPOINT_DIR=/work/runs/rea-checkpoints \
    SAPPER_MODEL=sonnet

# REA 6.9.0 需要符合版本要求的 Node 24；从官方镜像复制运行时。
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node_runtime /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# 情报收集与原生分析工具在同一次 apt 安装中处理；Ghidra 会带入所需 JDK。
RUN case "$WITH_GHIDRA" in \
        1) set -- ghidra ;; \
        0) set -- ;; \
        *) echo "WITH_GHIDRA 只能为 0 或 1" >&2; exit 2 ;; \
    esac \
    && apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git jq unzip zip file xxd less vim \
        procps psmisc lsof iproute2 iputils-ping net-tools tcpdump \
        python3 python3-pip libatomic1 \
        tmux ripgrep binutils patchelf cpio \
        gdb checksec radare2 afl++ qemu-user \
        netcat-traditional socat dnsutils whois openssl \
        nmap masscan whatweb wafw00f nikto gobuster ffuf wfuzz sqlmap nuclei \
        proxychains4 ruby "$@" \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages \
        pwntools ROPgadget ropper pycryptodome sympy \
    && gem install one_gadget --no-document \
    && npm install -g --allow-scripts=@anthropic-ai/claude-code @anthropic-ai/claude-code \
    && npm install -g rea-agents@6.9.0 \
    && npm cache clean --force

COPY lib/ /opt/sapper/lib/
COPY templates/pentest/ /opt/sapper/templates/pentest/
COPY docker/commander/ /opt/sapper/docker/commander/
COPY skills/pwn-chain/ /opt/sapper/skills/pwn-chain/
COPY skills/rea/ /opt/sapper/skills/rea/
COPY README.md LICENSE AGENTS.md /opt/sapper/

RUN useradd -m -s /bin/bash agent \
    && mkdir -p /work/runs /home/agent/.local/bin /home/agent/.claude/skills \
    && ln -s /opt/sapper/lib/sapper.py /home/agent/.local/bin/sapper \
    && ln -s /opt/sapper/skills/pwn-chain /home/agent/.claude/skills/pwn-chain \
    && ln -s /opt/sapper/skills/rea /home/agent/.claude/skills/rea \
    && chmod +x /opt/sapper/lib/sapper.py \
             /opt/sapper/docker/commander/entrypoint.sh \
             /opt/sapper/docker/commander/worker.sh \
             /opt/sapper/docker/commander/watchdog.sh \
    && chown -R agent:agent /work /home/agent /opt/sapper/docker/commander

USER agent
WORKDIR /work
ENTRYPOINT ["/opt/sapper/docker/commander/entrypoint.sh"]
