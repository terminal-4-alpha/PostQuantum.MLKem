import json, os, inspect
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
print(inspect.signature(ML_KEM_768._keygen_internal), inspect.signature(ML_KEM_768._encaps_internal))
out = {}
for name, K in [("MLKem512",ML_KEM_512),("MLKem768",ML_KEM_768),("MLKem1024",ML_KEM_1024)]:
    vs=[]
    for i in range(10):
        d,z,m=os.urandom(32),os.urandom(32),os.urandom(32)
        ek,dk=K._keygen_internal(d,z)
        Kk,c=K._encaps_internal(ek,m)
        assert K.decaps(dk,c)==Kk
        bad=bytearray(c); bad[i]^=1; bad=bytes(bad)
        Kbad=K.decaps(dk,bad)
        vs.append(dict(d=d.hex(),z=z.hex(),m=m.hex(),ek=ek.hex(),dk=dk.hex(),c=c.hex(),k=Kk.hex(),cBad=bad.hex(),kBad=Kbad.hex()))
    out[name]=vs
json.dump(out,open("mlkem-vectors.json","w"))
print("ok")
