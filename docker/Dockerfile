# 纯渗透研究指挥官镜像：工具集中安装，使用 CSC 指挥官与可选 Codex 工作者。
FROM node:24.22.3-bookworm-slim AS node_runtime

FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/home/agent/.local/bin:/usr/local/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    SAPPER_ROOT=/work/runs \
    SAPPER_LIB_DIR=/opt/sapper/lib \
    SAPPER_PENTEST_TEMPLATES=/opt/sapper/templates/pentest \
    REA_GHIDRA_CHECKPOINT_DIR=/work/runs/rea-checkpoints

# REA 6.9.0 需要符合版本要求的 Node 24；从官方镜像复制运行时。
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node_runtime /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# 情报收集与原生分析工具在同一次 apt 安装中处理；Ghidra 会带入所需 JDK。
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git jq unzip zip file xxd less vim \
        procps psmisc lsof iproute2 iputils-ping net-tools tcpdump \
        python3 python3-pip libatomic1 libgmp-dev libmpfr-dev libmpc-dev \
        tmux ripgrep binutils patchelf cpio \
        gdb checksec radare2 ghidra afl++ qemu-user \
        netcat-traditional socat dnsutils whois openssl \
        nmap masscan whatweb wafw00f nikto gobuster ffuf dirb wfuzz sqlmap nuclei hydra \
        binwalk exiftool redis-tools default-mysql-client postgresql-client \
        smbclient smbmap ldap-utils enum4linux responder impacket-scripts seclists \
        proxychains4 ruby \
    && rm -rf /var/lib/apt/lists/* /usr/share/seclists/IOCs /usr/share/seclists/Misc

# Kali 的 ropper 包已处理 Python 3.14；PyPI 的 filebytes 构建脚本仍依赖已移除的 ast.Str。
RUN apt-get update && apt-get install -y --no-install-recommends ropper \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages \
        requests pyjwt "unicorn==2.0.1.post1" pwntools ROPgadget pycryptodome sympy \
    && gem install one_gadget --no-document \
    && npm install -g @costrict/csc @openai/codex \
    && npm install -g rea-agents@6.9.0 \
    && npm cache clean --force
RUN pip3 install --no-cache-dir --break-system-packages gmpy2 z3-solver \
    || echo '可选的 gmpy2/z3 未安装；其余镜像构建继续'

COPY lib/ /opt/sapper/lib/
COPY docker/commander/codex-hooks.json /etc/codex/hooks.json
COPY templates/pentest/ /opt/sapper/templates/pentest/
COPY kb/ /opt/sapper/kb/
COPY skill/ /opt/sapper/skill/
COPY docker/commander/ /opt/sapper/docker/commander/
COPY skills/pwn-chain/ /opt/sapper/skills/pwn-chain/
COPY skills/rea/ /opt/sapper/skills/rea/
COPY docs/ /opt/sapper/docs/
COPY report/ /opt/sapper/report/
COPY README.md LICENSE AGENTS.md SKILL.md /opt/sapper/

RUN useradd -m -s /bin/bash agent \
    && mkdir -p /work/runs /home/agent/.local/bin /home/agent/.costrict/skills /home/agent/.codex/skills \
    && ln -s /opt/sapper/lib/sapper.py /home/agent/.local/bin/sapper \
    && ln -s /opt/sapper/skills/pwn-chain /home/agent/.costrict/skills/pwn-chain \
    && ln -s /opt/sapper/skills/rea /home/agent/.costrict/skills/rea \
    && ln -s /opt/sapper/skill /home/agent/.costrict/skills/sapper-setup \
    && ln -s /opt/sapper/skills/pwn-chain /home/agent/.codex/skills/pwn-chain \
    && ln -s /opt/sapper/skills/rea /home/agent/.codex/skills/rea \
    && ln -s /opt/sapper/skill /home/agent/.codex/skills/sapper-setup \
    && chmod +x /opt/sapper/lib/sapper.py \
             /opt/sapper/docker/commander/entrypoint.sh \
             /opt/sapper/docker/commander/worker.sh \
             /opt/sapper/docker/commander/watchdog.sh \
    && chown -R agent:agent /work /home/agent /opt/sapper/docker/commander

USER agent
WORKDIR /work
ENTRYPOINT ["/opt/sapper/docker/commander/entrypoint.sh"]
