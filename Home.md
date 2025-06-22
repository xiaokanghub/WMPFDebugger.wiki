Welcome to the WMPFDebugger wiki!
# 如何查找不同版本的关键函数偏移
## 10909版本
`{
    `"Version": 13909,`
    `"LoadStartHookOffset": "0x101F0E0",`
    `"CDPFilterHookOffset": "0x246FDC0",`
    `"ResourceCachePolicyHookOffset": "0x10731A0"`
}`
### LoadStartHookOffset
flue.dll 所在目录：
C:\Users\UserName\AppData\Roaming\Tencent\xwechat\xplugin\Plugins\RadiumWMPF\13909\extracted\runtime
在 IDA 打开flue.dll查找字符串 AppletIndexContainer::OnLoadStart，查找其交叉引用，跳转过去，得到如下：
![04415b602f3f47accfeb001198cabf1d](https://github.com/user-attachments/assets/79d7eb4d-33e6-4d43-b3e2-ed0c0a4f91df)
函数开头地址即为LoadStartHookOffset的值
### CDPFilterHookOffset
查找字符串 SendToClientFilter

![dd54b34b8f505490e9ab48a3dd47bacc](https://github.com/user-attachments/assets/2c706742-9c82-4047-a976-82ba382d41a3)

点击进去
![3816b2c38c8cecceb7a367395521d8ab](https://github.com/user-attachments/assets/ce4098f8-8efc-48a7-8948-f5ab4740b8e8)
查看交叉引用跳过去，F5反编译为伪代码
![106e2cca23281ed6870fe72e5d89d261](https://github.com/user-attachments/assets/b8968589-8489-4304-b88d-fa660f02ca3a)
sub_18246FDC0即为CDPFilterHookOffset的值
### ResourceCachePolicyHookOffset
查找字符串 WAPCAdapterAppIndex.js

![5994fe403b52ea3ae6af87cfa6ed99e7](https://github.com/user-attachments/assets/a11e49f7-5b13-42e2-b882-0aeb0087f990)

一般是第二个，有交叉引用的那个
![ba85820b57f626e388fa402f81854029](https://github.com/user-attachments/assets/edb5a769-423f-4b1a-a4e4-24a592a44424)
交叉引用函数头部地址即为ResourceCachePolicyHookOffset的值
### structOffset
从IDA里面回到LoadStartHookOffset地址，F5反编译出伪代码

![79755fc80cb2a1b2aca1a526ecddefb2](https://github.com/user-attachments/assets/0f874a08-6b7a-4b62-b4ed-20f6c9b2523f)

根据hook.js文件中的代码

`const passArgs = a1.add(56).readPointer().add(structOffset[0]).readPointer();`

structOffset[0]这个偏移是sub_18101F0E0(a1,a2)中a1偏移56位在读取指针地址再次偏移structOffset[0]后读取指针。于是先去找谁使用了a1+65

`v10 = sub_181001050(*(_QWORD *)(a1 + 56));`

我们继续跟进去

![4e645419e03ca8c5f73b5a80ac2a7f38](https://github.com/user-attachments/assets/ec4be0b3-aaeb-4106-92e1-39ca4f40826a)

这样就找到了structOffset[0]偏移值，即1360
下面这段代码是找第二第三个偏移值
`const passConditionPtr = passArgs.add(8).readPointer().add(structOffset[1]).readPointer().add(structOffset[2]).readPointer().add(structOffset[3]);`

这次是在passArgs，也就是刚刚上面函数的基础上去偏移读指针的，V10的基础上再去读

`sub_181732E90(v10, v11);`

 跟进这个函数里面，我们需要找一下a1+8的引用者

`v4 = sub_180FFADA0(*(_QWORD *)(a1 + 8));`

跟进去之后

`__int64 __fastcall sub_180FFADA0(__int64 a1)`
`{`
  `return *(_QWORD *)(a1 + 1312);`
`}`

便会发现我们需要的structOffset[1]，即1312

查看谁引用了v4

`result = sub_181031F60(v4);`

跟进去

`bool __fastcall sub_181031F60(__int64 a1)`
`{`
  `return *(_DWORD *)(*(_QWORD *)(a1 + 16) + 488LL) == 1101;`
`}`

即可得到structOffset[2]和structOffset[3]所需要的值，即16、488
至此structOffset所需要的值获取完毕