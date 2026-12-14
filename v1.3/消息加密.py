from cryptography.hazmat.primitives.asymmetric import mlkem,mldsa
from pathvalidate import is_valid_filename
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSAMuHasher
from cryptography.exceptions import InvalidTag,InvalidSignature,UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import math
from fractions import Fraction
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from hashlib import sha3_512 as sha3
import os
import secrets
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives import constant_time

from PyQt6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QFileDialog,QMessageBox,QWidget,QVBoxLayout

from 桥接接口_hqc import  decrypt

from 桥接接口_slh import  *
from 私钥加解密 import *
from 加密原语 import hasher_maker,encrypt_,xor_buffer,suanfa
from 文件加密 import showInfo, showWarm,QMessageBox
magic=4983469496906568914487877934861856809289047442692285886511892208267146676519
magic=magic.to_bytes(32)
suiji=1024*1024*8
def derive_key(key1,k1,c1,c2,salt):
    hkdf = HKDF(
        algorithm=hashes.SHA3_512(),
        length=64+24+32,
        salt=salt,
        info=magic+suanfa,
        )
    key=bytearray(64+24+32)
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

    def __init__(self,key1,k1,c1,c2,salt):

        key=derive_key(key1,k1,c1,c2,salt)
        self.key1=key[:32]
        self.key2=key[32:64]
        self.nonce1=key[64:64+12]
        self.nonce2=key[64+12:64+24]
        self.tag_key=key[64+24:64+24+32]
        self.aes=AESGCM(self.key1)
        self.cha=ChaCha20Poly1305(self.key2)
        self.len=0
        self.cleared=False
    def update(self,m):
        k=(self.len+1)^self.len
        xor_buffer(self.nonce1,k)
        xor_buffer(self.nonce2,k)
        self.len+=1
        return self.cha.encrypt(self.nonce2,self.aes.encrypt(self.nonce1,m,self.len.to_bytes(12)),self.len.to_bytes(12))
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
        self.tag_key=key[64+24:64+24+32]
        self.aes=AESGCM(self.key1)
        self.cha=ChaCha20Poly1305(self.key2)
        self.len=0
        self.cleared=False
        
    def update(self,m):
        k=(self.len+1)^self.len
        xor_buffer(self.nonce1,k)
        xor_buffer(self.nonce2,k)
        self.len+=1
        try:                   #尽量常数时间
            d=self.cha.decrypt(self.nonce2,m,self.len.to_bytes(12))
        except InvalidTag:
            d=self.aes.decrypt(self.nonce1,m,self.len.to_bytes(12))
            raise
        return self.aes.decrypt(self.nonce1,d,self.len.to_bytes(12))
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
        
class file:
        def __init__(self, f, long):
            self.f = open(f, 'rb')
            self.long = long
            self.len = math.ceil(Fraction(os.path.getsize(f) , long))
        def read(self):
            return self.f.read(self.long)

def write(f, msg):
        f.write(msg)



def tianchong(size:int)->int:
    a=size+32
    if a<=3*1024**2:
         return 3*1024**2-a
    return secrets.randbelow(suiji)
def jiami(message,name,mipath='文件——密文'):
    try:
        if len(message)>=96398208:
            return 5
        changdu=tianchong(len(message)).to_bytes(10)
        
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
        try:
            private_key_sign=mldsa.MLDSA87PrivateKey.from_seed_bytes(a)
        except UnsupportedAlgorithm,ValueError:
            f_s.close()
            return 4
        si_sign=b
        f_s.close()

        hasher_=hasher_maker(private_key_sign.public_key(),get_pk(si_sign),into=magic)
        key1,c1= public_key.encapsulate()

        hasher_.update(key1)
        hasher_.update(c1)

        k1,c_1=encrypt_(pk)
        hasher_.update(k1)
        hasher_.update(c_1)
        salt=os.urandom(64)
        hasher_.update(salt)
        
        cipher = zs(key1,k1,c1+public_key.public_bytes_raw(),c_1,salt)
        del key1,k1
        
        f_ = open(mipath, 'wb')
        f_.write(magic)
        
        f_.write(salt)
        f_.write(c1+c_1)
        mu=hasher_.digest()

        signature = private_key_sign.sign_mu(mu[0])
        f_.write(signature+sign(si_sign,mu[1]))
        f_.write(cipher.update(old))
        f_.write(cipher.update(changdu))
        f_.write(cipher.update(message))
        f_.write(cipher.update(b''))

        p=os.urandom(int.from_bytes(changdu))
        tag=Poly1305.generate_tag(cipher.tag_key,p)
        f_.write(p)
        f_.write(tag)
        f_.close()
        cipher.clear()
        with open(name + '——公钥', 'r+b') as f_gong:
            f_gong.write(mu[1])
        return 1
    finally:
        try:
             cipher.clear()
        except NameError:
             pass
class ToolongError(Exception):
     pass

def jiemi(name,mipath='文件——密文'):
    try:
        if os.path.getsize(mipath)>1024**2*100:
            raise ToolongError
        f = open(mipath, 'rb')
        a=f.read(32)
        if a!=magic:
            return 2
        salt=f.read(64)
        c1 = f.read(1568)

        c_1=f.read(14421)

        text=f.read(4627)
        te=f.read(49856)
        f_s = open(name + '——私钥', 'rb')
        old,seed = dusi_jie(f_s)
        f_s.close()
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
        hasher_=hasher_maker(public_key_sign,g_sign,into=magic)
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

        
        verify(g_sign, t[1], te)

        cipher = zs_(key1,k1,c1+private_key.public_key().public_bytes_raw(),c_1,salt)
        del k1,key1
        symbol=constant_time.bytes_eq(cipher.update(f.read(64+32)),old)
        if not symbol:
            z=QMessageBox.information(None, '提示', "检查到解密顺序与对方加密顺序不同，是否继续解密(本条是消息)？",QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.No)
            if z==QMessageBox.StandardButton.No:
                f.close()
                return 4


        changdu=cipher.update(f.read(10+32))

        changdu=int.from_bytes(changdu)
        m=f.read(os.path.getsize(f.name)-f.tell()-32-16-changdu)
        m=cipher.update(m)
        if not cipher.update(f.read(32))==b'':
            raise InvalidTag

        try:
            Poly1305.verify_tag(cipher.tag_key,f.read(changdu),f.read())
        except InvalidSignature:
            raise InvalidTag
        f.close()
        cipher.clear()
        with open(name + '——私钥', 'r+b') as f_s:
            f_s.write(t[1])
        return m
    finally:
        try:
             cipher.clear()
        except NameError:
             pass