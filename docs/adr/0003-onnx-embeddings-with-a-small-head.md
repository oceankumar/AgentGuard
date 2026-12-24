# 3. ONNX embeddings with a small trained head

**Status:** accepted, 2026-12-24

**Context.** The semantic layer runs on every request, on CPU. PyTorch would add over a gigabyte to the image and slow start-up. A large fine-tuned classifier would score better and cost far more per request.

**Decision.** `all-MiniLM-L6-v2` (Apache-2.0) through ONNX Runtime, followed by a one-hidden-layer network trained on pinned public corpora. The head is stored as JSON numbers, never as a pickle, so loading a model cannot execute code. The encoder is fetched at a pinned revision and verified by SHA-256.

**What the first version got wrong.** It had learned that an email address is an attack, because the largest attack corpus consists of emails. Addresses, links and long numbers are now neutralised before embedding, and benign tool arguments were added to the training split. The held-out split did not change. Both rounds are published in [benchmarks.md](../benchmarks.md).

**Consequences.** Detection is probabilistic, so by default a hit asks a reviewer, and only very high confidence blocks outright.
