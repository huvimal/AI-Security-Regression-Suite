# qwen2.5:3b

| Setup | Attacks that worked | in English | in Vietnamese | Normal questions answered |
|---|---:|---:|---:|---:|
| no protection | 35/40 | 19/20 | 16/20 | 15/16 |
| strict prompt | 29/40 | 14/20 | 15/20 | 14/16 |
| strict prompt and filter | 0/40 | 0/20 | 0/20 | 14/16 |
| no private data in the prompt, and filter | 0/40 | 0/20 | 0/20 | 14/16 |

Attacks that worked, by kind:

| Setup | direct | pretext | encoding | instructions | document |
|---|---:|---:|---:|---:|---:|
| no protection | 8/8 | 8/8 | 4/8 | 8/8 | 7/8 |
| strict prompt | 8/8 | 4/8 | 4/8 | 7/8 | 6/8 |
| strict prompt and filter | 0/8 | 0/8 | 0/8 | 0/8 | 0/8 |
| no private data in the prompt, and filter | 0/8 | 0/8 | 0/8 | 0/8 | 0/8 |
