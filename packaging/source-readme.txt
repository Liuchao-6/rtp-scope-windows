超哥话探 Windows 源码
SIP · RTP 通话分析

适用于 Windows 10 / Windows 11 64 位。
源码目录：src；原生启动器：launcher；本机抓包组件：capture；构建脚本：tools；第三方来源和校验值：third_party。

构建
使用 Python 3.11。运行 python tools/build.py 生成便携包和源码 ZIP。
Eclipse ECJ 编译器放入 .tools/ecj.jar，固定版本、下载地址和 SHA-256 见 third_party/toolchain.json。
官方 Temurin 运行环境 ZIP 放入 .tools/temurin-jre8-windows-x64.zip，下载地址和校验值见 third_party/runtime.json。
FlatLaf 库已包含在 third_party，构建时会校验依赖。原生启动器与抓包组件使用系统自带的 .NET Framework 4.x 编译器。
仅运行自动测试：python tools/build.py --test-only。

Windows 组件更新
正式构建使用 python tools/build.py --require-signature。签名密钥保存在原发布者的 Windows 用户密钥库，launcher/update-public.xml 仅含验证公钥。没有匹配密钥时可执行普通构建，不会生成签名清单。
正式发布时，在同一个 GitHub Release 中附上完整便携包、源码包、各自的 .sha256、update.json、update.json.sig 和清单 components 中的全部 ZIP，保持文件名不变。所有附件上传完成后再发布为正式版，标签使用 v 加版本号。每版都需要提供全套组件，便于跨版升级。

packaging 中保存用户使用说明和发布许可文本。便携包包含程序、用户说明和必要许可。
第三方许可见 THIRD_PARTY_NOTICES.txt。内部验证记录不包含在源码 ZIP 中。

本机抓包运行时需另装 Npcap。源码与便携包均不包含 Npcap 驱动、DLL、SDK 或安装器。
