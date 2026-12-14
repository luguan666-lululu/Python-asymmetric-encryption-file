from cryptography.hazmat.primitives.asymmetric import mlkem,mldsa
from pathvalidate import is_valid_filename
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSAMuHasher
from cryptography.exceptions import InvalidTag,InvalidSignature,UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher,  modes,algorithms
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import math
from fractions import Fraction
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from hashlib import sha3_512 as sha3
from hashlib import sha3_256
import os

from PyQt6 import QtCore, QtGui, QtWidgets,uic
from PyQt6.QtWidgets import QInputDialog
from PyQt6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QFileDialog,QMessageBox,QWidget,QVBoxLayout
from Crypto.PublicKey import SLHDSA

from 桥接接口_hqc import *
from 桥接接口_slh import  *
from 私钥加解密 import *
tianchongfn=1100
suanfa = (
    b"PAEF/ML-KEM-1024+HQC-5-v5.1.0/"
    b"HKDF-SHA3-512/"
    b"ML-DSA-87+SLH-DSA-SHAKE-256f/"
    b"AES256GCM+CHACHA20POLY1305"
)
fenkuai=4*1024*1024  #建议小于16gb
magic=7173652828892040422602214684981408631467807257282976502529641486308420901924
magic=magic.to_bytes(32)
class aesecb_en:
    def __init__(self,key):
        self.k=Cipher(algorithms.AES256(key),mode=modes.ECB(),backend=None).encryptor()
    def encrypt(self,data):
        k=len(data)%16
        if k:
            return self.k.update(data[:len(data)-k])+data[len(data)-k:]
        else:
            return self.k.update(data)
class aesecb_de:
    def __init__(self,key):
        self.k=Cipher(algorithms.AES256(key),mode=modes.ECB(),backend=None).decryptor()
    def decrypt(self,data):
        k=len(data)%16
        if k:
            return self.k.update(data[:len(data)-k])+data[len(data)-k:]
        else:
            return self.k.update(data)

def xor_buffer(buffer,inter:int) -> None:
    k=inter.to_bytes(12)
    with memoryview(buffer).cast("B") as view:
        if view.readonly:
            raise TypeError("buffer 必须可写")

        for i in range(len(view)):
            
            view[i] ^= k[i]


def derive_key(key1,k1,c1,c2,salt):
    hkdf = HKDF(
        algorithm=hashes.SHA3_512(),
        length=64+24+64,
        salt=salt,
        info=magic+suanfa,
        )
    key=bytearray(64+24+64)
    ikm = bytearray(len(key1)+len(k1)+len(c1)+len(c2))
    try:
        
        ikm[0:len(key1)]=key1
        ikm[len(key1):len(key1)+len(k1)]=k1
        ikm[len(key1)+len(k1):len(key1)+len(k1)+len(c1)]=c1
        ikm[len(key1)+len(k1)+len(c1):]=c2
        hkdf.derive_into(ikm,key)
    finally:
        ikm[:]=bytearray(len(ikm))
    return memoryview(key)
class zs:
    def __init__(self,key1,k1,c1,c2,salt,size):

        key=derive_key(key1,k1,c1,c2,salt)
        self.key1=key[:32]
        self.key2=key[32:64]
        self.nonce1=key[64:64+12]
        self.nonce2=key[64+12:64+24]
        self.tag_key=key[64+24:64+24+64]
        self.aes=AESGCM(self.key1)
        self.cha=ChaCha20Poly1305(self.key2)
        self.len=0
        self.huanc=bytearray(min(fenkuai,size)+16)
        self.cleared=False
    def update(self,m):
        k=(self.len+1)^self.len
        xor_buffer(self.nonce1,k)
        xor_buffer(self.nonce2,k)
        self.len+=1
        if type(m)is bytes:
            return self.cha.encrypt(self.nonce2,self.aes.encrypt(self.nonce1,m,self.len.to_bytes(12)),self.len.to_bytes(12))
        k=memoryview(m)[:len(m)-32]
        f=memoryview(self.huanc)[:len(m)-16]
        self.aes.encrypt_into(self.nonce1,k,self.len.to_bytes(12),f)
        self.cha.encrypt_into(self.nonce2,f,self.len.to_bytes(12),m)
        return m
    def clear(self):
        if self.cleared:
            return
        self.cleared=True
        del self.aes,self.cha
        self.key1[:]=bytearray(len(self.key1))
        self.key2[:]=bytearray(len(self.key2))
        self.tag_key[:]=bytearray(len(self.tag_key))
        self.nonce1[:]=bytearray(len(self.nonce1))
        self.nonce2[:]=bytearray(len(self.nonce2))

class zs_:
    def __init__(self,key1,k1,c1,c2,salt):

        key=derive_key(key1,k1,c1,c2,salt)
        self.key1=key[:32]
        self.key2=key[32:64]
        self.nonce1=key[64:64+12]
        self.nonce2=key[64+12:64+24]
        self.tag_key=key[64+24:64+24+64]
        self.aes=AESGCM(self.key1)
        self.cha=ChaCha20Poly1305(self.key2)
        self.len=0
        self.cleared=False
    def chushi(self,size):
        self.huanc=bytearray(min(fenkuai,size)+16)


    def update(self,m):
        k=(self.len+1)^self.len
        xor_buffer(self.nonce1,k)
        xor_buffer(self.nonce2,k)
        self.len+=1
        if type(m)is bytes:
            m=memoryview(m)
            try:                   #尽量常数时间
                d=self.cha.decrypt(self.nonce2,m[:],self.len.to_bytes(12))
            except InvalidTag:
                d=self.aes.decrypt(self.nonce1,m[:-16],self.len.to_bytes(12))
                raise
            return self.aes.decrypt(self.nonce1,d,self.len.to_bytes(12))
        k=memoryview(self.huanc)[:len(m)-16]
        f=memoryview(m)[:len(m)-32]
        try:
            try:                   #尽量常数时间
                self.cha.decrypt_into(self.nonce2,m,self.len.to_bytes(12),k)
            except InvalidTag:
                self.aes.decrypt_into(self.nonce1,k,self.len.to_bytes(12),f)
                raise
            
            self.aes.decrypt_into(self.nonce1,k,self.len.to_bytes(12),f)

        except InvalidTag:
            f=memoryview(m)
            f[:]=bytearray(len(f))#清零缓冲区
            f=memoryview(self.huanc)
            f[:]=bytearray(len(f))
            raise

        return f,m
    def clear(self):
        if self.cleared:
            return
        self.cleared=True
        del self.aes,self.cha
        self.key1[:]=bytearray(len(self.key1))
        self.key2[:]=bytearray(len(self.key2))
        self.tag_key[:]=bytearray(len(self.tag_key))
        self.nonce1[:]=bytearray(len(self.nonce1))
        self.nonce2[:]=bytearray(len(self.nonce2))

class hasher_maker:
    def __init__(self,a,b,into=None,copy=False):
        if copy:
            return
        else:
            self.hash1=MLDSAMuHasher(a)
            self.hash1.update(b)
            self.hash2=sha3(a.public_bytes_raw()+b)
            if into is None:
                self.update(magic)
            else:
                self.update(into)
            self.update(suanfa)
    def update(self,m):
        self.hash1.update(m)
        self.hash2.update(m)
    def digest(self):
        return self.hash1.finalize(),self.hash2.digest()
    def copy(self):
        hash1=self.hash1.copy()
        hash2=self.hash2.copy()
        a=hasher_maker(None,None,copy=True)
        a.hash1=hash1
        a.hash2=hash2
        return a
class _:
    def result(self):
        return None


#       ------------------加密代码 ------------------


class workers:
    def __init__(self,a:list):
        self.a=a
        self.buffers = a.copy()
    def read(self):
        k=self.a[-1]
        del self.a[-1]
        return k
    def buchong(self,a):
        if a is None:
            return
        self.a.append(a)
    def clear(self):
        for i in self.buffers:
            it=memoryview(i)
            it[:]=bytearray(len(i))

def tianchong(size:int,long:int)->int:
    a=size+32*long
    mb=1024*1024
    if 0<=a<=mb:
        return 1024*1024-a
    
    n=1<<math.ceil(math.log2(a))
    if n<=256*mb:
        return n-a
    n=math.ceil(256*mb*1.5**math.ceil(math.log(a/(256*mb),1.5)))
    if n<=2*1024**3:
        return n-a
    n=math.ceil(2*1024**3*1.25**math.ceil(math.log(a/(2*1024**3),1.25)))
    if n<=16*1024**3:
        return n-a
    n=8*1024**3*math.ceil(a/(6*1024**3))
    return n-a

class changeError(Exception):
    pass


def jiami(path,name,miname='文件——密文'):
    try:
        f_gong = open(name + '——公钥', 'rb')
        old=f_gong.read(64)
        g=f_gong.read()
        try:
            public_key = mlkem.MLKEM1024PublicKey.from_public_bytes(g[2592+64:64+1568+2592])
        except UnsupportedAlgorithm,ValueError:
            f_gong.close()
            return 4
        pk=g[1568+2592+64:]
        f_gong.close()
        f_s=open(name + '——私钥', 'rb')
        a,b=dusi_jia(f_s)
        f_s.close()
        try:
            private_key_sign=mldsa.MLDSA87PrivateKey.from_seed_bytes(a)
        except UnsupportedAlgorithm,ValueError:
            f_s.close()
            return 4
        si_sign=b

        hasher_=hasher_maker(private_key_sign.public_key(),get_pk(si_sign))
        key1,c1= public_key.encapsulate()

        hasher_.update(key1)
        hasher_.update(c1)

        k1,c_1=encrypt_(pk)

        hasher_.update(k1)
        hasher_.update(c_1)

        filename = Path(path).name.encode()
        
        

        class file:
            def __init__(self, f, long):
                self.f = open(f, 'rb')
                self.long = long
                self.size=os.path.getsize(f)
                self.len = math.ceil(Fraction(self.size , long))
            def read(self,d):
                if self.f.tell()+self.long>=self.size:
                    d=memoryview(d)[:self.size-self.f.tell()+32]
                    f=memoryview(d)[:self.size-self.f.tell()]
                    if self.f.readinto(f)!=len(f):
                        raise changeError
                    return d
                f=memoryview(d)[:self.long]
                if self.f.readinto(f)!=len(f):
                    raise changeError
                return d

        def write(f, msg):
            f.write(msg)
            return msg
        f = file(path,fenkuai) 
        yanma=tianchong(f.size,f.len)
        changdu=yanma.to_bytes(10)
        salt=os.urandom(64)
        hasher_.update(salt)
        cipher = zs(key1,k1,c1+public_key.public_bytes_raw(),c_1,salt,f.size)
        f_ = open(miname, 'wb')
        f_.write(magic)
        
        f_.write(salt)
        
        f_.write(c1+c_1)

        long = len(filename)+32
        long=long.to_bytes(2)
        
        
        mu=hasher_.digest()
        signature = private_key_sign.sign_mu(mu[0])
        f_.write(signature)
        f_.write(sign(si_sign,mu[1]))

        f_.write(cipher.update(old))
        f_.write(cipher.update(long))
        filename_en=cipher.update(filename)
        f_.write(filename_en)

        r=os.urandom(tianchongfn-int.from_bytes(long))
        tag=Poly1305.generate_tag(cipher.tag_key[32:],r)
        f_.write(r)
        f_.write(tag)
        f_.write(cipher.update(changdu))

        

        if f.len >= 3:
            worker=workers([bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32)] if f.len>3 else [bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32)])
            try :
                with ThreadPoolExecutor(max_workers=3) as pool:
                    du = pool.submit(f.read,worker.read())
                    du_jieguo = du.result()
                    du = pool.submit(f.read,worker.read())
                    jiami = pool.submit(cipher.update, du_jieguo)
                    xie = _()
                    for i in range(f.len - 2):
                        du_jieguo = du.result()
                        du = pool.submit(f.read,worker.read())
                        jiamijieguo = jiami.result()
                        jiami = pool.submit(cipher.update, du_jieguo)
                        worker.buchong(xie.result())
                        xie = pool.submit(write, f_, jiamijieguo)

                    du_jieguo = du.result()
                    jiamijieguo = jiami.result()
                    jiami = pool.submit(cipher.update, du_jieguo)
                    worker.buchong(xie.result())
                    xie = pool.submit(write, f_, jiamijieguo)
                    jiamijieguo = jiami.result()
                    worker.buchong(xie.result())
                    xie = pool.submit(write, f_, jiamijieguo)
                    xie.result()
            except:
                worker.clear()
                raise
        else:  # 文件大小太小，不用线程加速
            try:
                for i in range(f.len):
                    k=bytearray(min(fenkuai , f.size)+32)
                    k=f_.write(cipher.update(f.read(k)))
            except:
                try:
                    k=memoryview(k)
                    k[:]=bytearray(len(k))
                except NameError:
                    pass
                raise
        f.f.close()
        f_.write(cipher.update(b''))
        
        yanzheng=Poly1305(cipher.tag_key[:32])
        cipher.clear()
        while yanma>0:
            if yanma>=fenkuai*2:
                temp=os.urandom(fenkuai*2)
                yanzheng.update(temp)
                f_.write(temp)
            else:
                temp=os.urandom(yanma)
                yanzheng.update(temp)
                f_.write(temp)
            yanma-=fenkuai*2
        f_.write(yanzheng.finalize())
        
        f_.close()
        with open(name + '——公钥', 'r+b')as f_gong:
            f_gong.seek(0)
            f_gong.write(mu[1])
        return 1
    finally:
        try:
            cipher.clear()
        except NameError:
            pass
            
#       ------------------解密代码 ------------------



def jiemi(f_,f,key1,k1,c1,c_1,public_key,public_key_sign,g_sign,nonce,salt,name,rename='',muli='.'):
    try:
        a=f.read(32)
        if a!=magic:
            raise
        f.seek(f.tell()+1568+14421+64,0)
        text=f.read(4627)
        f.seek(f.tell()+49856,0)
        hasher_=hasher_maker(public_key_sign,g_sign)
        class file_decrypt:
            def __init__(self, f, long,c):
                self.f = f
                self.long = long+32
                self.size=os.path.getsize(f.name) - f.tell()-c-32-16
                self.len = math.ceil(Fraction(self.size, self.long))
                

            def read(self,k):
                if self.size>=self.long:
                    self.size-=self.long
                    if self.f.readinto(k)!=len(k):
                        raise changeError
                    
                    return k
                else:
                    k=memoryview(k)[:self.size]
                    if self.f.readinto(k)!=len(k):
                        raise changeError
                    return k

        def write(file,data):

            file.write(data[0])
            return data[1]
        hasher_.update(key1)
        hasher_.update(c1)

        hasher_.update(k1)
        hasher_.update(c_1)
        hasher_.update(salt)
        t=hasher_.digest()
        
        public_key_sign.verify_mu(text,t[0])
        if t[1]!=nonce:
            raise InvalidSignature

        cipher = zs_(key1,k1,c1+public_key,c_1,salt)
        cipher.update(f.read(64+32))
        fnl=f.read(2+32)
        fnl=cipher.update(fnl)
        
        fn = f.read(int.from_bytes(fnl))
        fn=cipher.update(fn)

        if not Path(fn.decode()).name==fn.decode():
            f.close()
            return 2
        if not is_valid_filename(fn.decode()):
            f.close()
            return 2

        
        try:
            Poly1305.verify_tag(cipher.tag_key[32:],f.read(tianchongfn-int.from_bytes(fnl)),f.read(16))
        except InvalidSignature:
            raise InvalidTag

        changdu=f.read(10+32)

        changdu=cipher.update(changdu)
        
        changdu=int.from_bytes(changdu)
        f = file_decrypt(f, fenkuai,changdu)  
        cipher.chushi(f.size)
        if f.len >= 3:
            worker=workers([bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32)] if f.len>3 else [bytearray(fenkuai+32),bytearray(fenkuai+32),bytearray(fenkuai+32)])
            try:
                with ThreadPoolExecutor(max_workers=3) as pool:
                    du = pool.submit(f.read,worker.read())
                    du_jieguo = du.result()
                    du = pool.submit(f.read,worker.read())
                    jiami = pool.submit(cipher.update, du_jieguo)
                    xie = _()
                    for i in range(f.len - 2):
                        du_jieguo = du.result()
                        du = pool.submit(f.read,worker.read())
                        jiamijieguo = jiami.result()
                        jiami = pool.submit(cipher.update, du_jieguo)
                        worker.buchong(xie.result())
                        xie = pool.submit(write,f_, jiamijieguo)

                    du_jieguo = du.result()
                    jiamijieguo = jiami.result()
                    jiami = pool.submit(cipher.update, du_jieguo)
                    worker.buchong(xie.result())
                    xie = pool.submit(write,f_, jiamijieguo)
                    jiamijieguo = jiami.result()
                    worker.buchong(xie.result())
                    xie = pool.submit(write,f_, jiamijieguo)
                    worker.buchong(xie.result())
            finally:
                worker.clear()

        else:
            buffer =bytearray(min(fenkuai + 32, f.size))
            k=buffer
            try:
                for i in range(f.len):
                    k=write(f_,cipher.update(f.read(k)))
            finally:
                i=memoryview(buffer)
                i[:]=bytearray(len(buffer))
        cipher.update(f.f.read(32))
        yanzheng=Poly1305(cipher.tag_key[:32])
        cipher.clear()
        while changdu>0:
            if changdu>=fenkuai*2:
                temp=f.f.read(fenkuai*2)
                yanzheng.update(temp)   
            else:
                temp=f.f.read(changdu)
                yanzheng.update(temp)
            changdu-=fenkuai*2
        try:
            yanzheng.verify(f.f.read(16))
        except InvalidSignature:
            raise InvalidTag
        
        f_.close()
        f.f.close()
        if rename:
            os.replace(f_.name,rename)
            with open(name + '——私钥', 'r+b')as f_s :
                f_s.write(t[1])
            return 1
        os.replace(f_.name,os.path.join(muli,fn.decode()))
        with open(name + '——私钥', 'r+b')as f_s :
            f_s.write(t[1])
        return 1
    finally:
        try:
            cipher.clear()
        except NameError:
            pass




def line(name,miname='文件——密文'):
    try:
        f = open(miname, 'rb')
        a=f.read(32)
        if a!=magic:
            return 2
        salt=f.read(64)
        c1 = f.read(1568)

        c_1=f.read(14421)

        text=f.read(4627)
        te=f.read(49856)
        with open(name + '——私钥', 'rb')as f_s :
            old,seed = dusi_jie(f_s)
        
        try:
            private_key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed[32+128:96+128])
        except UnsupportedAlgorithm,ValueError:
                
                return 4
        pk=seed[96+128:]
        f_s.close()
        f_g=open(name + '——公钥', 'rb')
        f_g.seek(64,0)
        try:
            public_key_sign=mldsa.MLDSA87PublicKey.from_public_bytes(f_g.read(2592))
        except UnsupportedAlgorithm,ValueError:
                f_g.close()
                return 4
        g_sign=f_g.read(64)
        f_g.close()
        hasher_=hasher_maker(public_key_sign,g_sign)
        


        key1=private_key.decapsulate(c1)


        k1=decrypt(pk,c_1)

        hasher_.update(key1)
        hasher_.update(c1)
        hasher_.update(k1)
        hasher_.update(c_1)
        hasher_.update(salt)
        t=hasher_.digest()

        try:
            public_key_sign.verify_mu(text,t[0])
        except InvalidSignature:
            return 3
        try:
            verify(g_sign, t[1], te)
        except InvalidSignature:
            return 3


        nonce=t[1]
        cipher = zs_(key1,k1,c1+private_key.public_key().public_bytes_raw(),c_1,salt)
        symbol=constant_time.bytes_eq(cipher.update(f.read(64+32)),old)

        fnl=f.read(2+32)
        fnl=cipher.update(fnl)

        fn = f.read(int.from_bytes(fnl))
        fn=cipher.update(fn)

        cipher.clear()
        f.seek(0)
        return f,key1,k1,c1,c_1,private_key.public_key().public_bytes_raw(),public_key_sign,g_sign,nonce,salt,fn.decode(),symbol
    finally:
        try:
            cipher.clear()
        except NameError:
            pass
    #       ------------------生成密钥代码 ------------------

def shengcheng(name):

    if os.path.exists(name+'——私钥'):
        return 3                #有重名回3
    if os.path.exists(name+'——公钥'):
        return 3
    private_key = mlkem.MLKEM1024PrivateKey.generate()
    public_key=private_key.public_key()
    private_key_sign = mldsa.MLDSA87PrivateKey.generate()

    public_key_sign=private_key_sign.public_key()
    pk, sk = generate_keypair()

    pk_sign, sk_sign = get_sign_key()#64,128
    
    s=private_key_sign.private_bytes_raw()+sk_sign+private_key.private_bytes_raw()+sk
    p=b'0'*64+public_key_sign.public_bytes_raw()+pk_sign+public_key.public_bytes_raw()+pk
    sha=sha3_256(p).hexdigest()
    with open(name+'——公钥','wb')as f:
        f.write(p)
    
    return 1,s,sha
