# U-AB 预注册 · 隐身方案 A「latch steering / 牺牲槽」验证（2026-11-07 18:3x）

> 依据 C-367：写者锁存**最后发出**的 32B store，并把它当作落点。
> **方案 A**：在每次合格 burst 之后，**再补一条 32B 牺牲 store**（写到专用死槽），
> 使写者锁存的是牺牲槽而不是活 va_list。相对 p9/p11/拆宽（改宽度/去保存）它是**纯追加、
> 不改 ABI、不动 FP 保存**，因此没有前四轮的回归风险。

## 臂（同 boot，各 100 s，vam8，帧布局经反汇编核对 save@sp+0x60 不变）

| 臂 | decoy | 预测（若 C-367 成立） |
|---|---|---|
| ref | 无 | 落点 = burst 末条（save+0xE0，topva 0x300） |
| after | burst **之后**补一条 `stp q0,q1` → save+0x180 | 落点 **移到 save+0x180**（topva 0x260） |
| before | burst **之前**补一条 → save+0x180 | 落点**仍** = save+0xE0（topva 0x300）⇒ 证明是"最后发出"而非"存在牺牲槽" |

判据：每臂 ≥8 事件；`after` 与 `ref/before` 的落点差必须 **> 0x40**（> 噪声）。

## 方案 A 的部署形态（若验证通过）

对自研二进制（gw/musl 静态件）在变参 prologue 的 FP 保存之后插入一条
`stp q0,q1,[x_scratch]`（x_scratch = 每线程 32B 死槽）：不改寄存器、不改 ABI、不碰 va_list。
代价 = 每次调用一条 store；收益 = 落点从活栈帧移到死槽。
