# Generates a fully unrolled Keccak-f[1600] round body (FIPS 202) with lanes in locals.
# Lane A[x,y] is stored as a{x+5y}.
R = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]  # R[x][y]
L = []
w = L.append
w("// θ")
for x in range(5):
    w(f"ulong c{x} = a{x} ^ a{x+5} ^ a{x+10} ^ a{x+15} ^ a{x+20};")
for x in range(5):
    w(f"ulong d{x} = c{(x-1)%5} ^ BitOperations.RotateLeft(c{(x+1)%5}, 1);")
for y in range(5):
    w(" ".join(f"a{x+5*y} ^= d{x};" for x in range(5)))
w("// ρ and π: B[y, 2x+3y] = ROT(A[x,y], r[x,y])")
B = {}
for x in range(5):
    for y in range(5):
        X, Y = y, (2*x+3*y) % 5
        r = R[x][y]
        src = f"a{x+5*y}"
        expr = src if r == 0 else f"BitOperations.RotateLeft({src}, {r})"
        B[X+5*Y] = expr
for i in range(25):
    w(f"ulong b{i} = {B[i]};")
w("// χ")
for y in range(5):
    for x in range(5):
        w(f"a{x+5*y} = b{x+5*y} ^ (~b{(x+1)%5+5*y} & b{(x+2)%5+5*y});")
w("// ι")
w("a0 ^= RoundConstants[round];")
body = "\n".join("            " + l for l in L)
load = "\n".join(f"        ulong a{i} = state[{i}];" for i in range(25))
store = "\n".join(f"        state[{i}] = a{i};" for i in range(25))
open("permute_body.txt","w").write(f"{load}\n\n        for (int round = 0; round < 24; round++)\n        {{\n{body}\n        }}\n\n{store}\n")
print(len(L), "lines")
