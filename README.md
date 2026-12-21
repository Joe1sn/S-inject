![](./assets/joe1sn-S_inject-green.svg)  ![](./assets/windows-C++-yellow.svg)

<h1><p align="center">S-inject</p></h1>

<p align="center">DLL+Shellcode的Windows注入免杀工具</p>

<p align="center"><img src="./assets/image-20240205141410967.png"></p>

只是罗列各种方法，免杀推荐搭配其他技巧，要具体灵活使用

**须知：**

1. 反射式注入（手动映射）参考了著名github项目：https://github.com/stephenfewer/ReflectiveDLLInjection
   **2025-11-28更新后支持所有dll**
2. Shellcode使用base64编码后的shellcode
3. 相关测试的DLL文件在`Test Files`文件夹中

**免责声明：** 本工具仅供教育和授权测试目的使用。开发者及贡献者不支持、不鼓励也不赞成任何非法或未经授权的使用。 用户有责任确保其使用本工具的行为符合所有适用的法律法规。严禁将本工具用于任何未经授权的活动。 开发者及贡献者对使用本工具造成的任何损害或后果不承担责任。使用前请自行承担风险。 通过使用本工具，您同意这些条款，并对您的行为承担全部责任。

<p align="center"><img src="./assets/image-20250914204952974.png"></p>

<p align="center"><img src="./assets/image-20250914210256156.png"></p>

<p align="center"><img src="./assets/e22d7a1942a69228078be4ff25110db1.png"></p>



# Update

- **[2026-12-21]** 开源许可协议更新为[mitnc](https://github.com/the-shop/mitnc/)，禁止Anthropic进行数据采集

- **[2026-10-4]** 添加workflow的手动触发器，其他用户只需要fork后再action中新建workflow然后run即可重新构建，从而得到二进制的编译文件

- **[2026-5-16]** 添加基础 DLL 注入的GUI测试方式。支持对选定的进程进行 远程线程注入、APC队列注入、反射式注入(manual mapping)的自动测试方式，通过测试验证软件防护DLL注入的能力

- **[2026-5-13]** 修正了github workflow，可以直接在action中下载到github自动编译的最终exe产物

- **[2026-5-10]** 提升代码指令，修复了VirtualAlloc参数错误和Cmake中32位编译对asm的支持

- **[2026-2-28]** 提供poolparty的不稳定二进制发行版

- **[2026-2-8]** 测试小功能，新增PoolParty注入，**注意：** 二进制Release暂不包含该部分更新，请自行编译。目前只提供shellcode注入且并不能保证稳定性，测试了使用Reflective Inject的Shellcode尝试注入dll，但是需要SeDebug权限而且必须先让目标进程处于调试状态（例如使用x64dbg附加后脱离），所以该版本代码暂时不提供dll注入，也无法保证shellcode一定能够注入。该部分使用：https://github.com/SafeBreach-Labs/PoolParty 项目进行改造。

- **[2026-1-19]** 小更新，移除双击程序出现的黑框，修复了下拉列表出错的bug.

- **[2026-1-16]** 小更新，不使用windows窗口，直接使用`imgui`窗口（从`WinMain`到`main`），并简化无窗口时的参数解析。虽然目前有bug...

- **[2025-11-28]** 更新窗口大小，反射式注入增强
  
  1. 现在支持**任意x64 DLL**文件的反射式注入
  2. 增强了对异常处理`.pdata`的映射功能。作者发现很多（包含该软件之前的版本）手动映射、反射注入对带有`try except`代码的dll无法实现注入后异常处理的运行，所以特意新增该功能。
  
- **[2025-9-15]** 更新终端化操作，添加参数可以快速完成注入，主要新增了读取base64后的shellcode的文件来完成超长shellcode注入。用例见下方Feature的更新描述

- **[2025-9-14]** 更新界面操作逻辑，优化代码结构，更新了imgui，新增 [issue 8](https://github.com/Joe1sn/S-inject/issues/8) 的功能， **该版本暂时不持支纯终端使用**。

  v1.0版本 readme: [README](./doc/version1.0_README.md)

  v2.0版本 readme: [README](./doc/version2.0_README.md)

- **[2025-7-1]** 修改为cmake项目，在项目中新建`build`目录后，使用`cmake ..`后`cmake .. -G "Visual Studio 17 2022" -A x64` 可以生成64位的sln项目，之后使用`cmake --build . --config Release`可以直接编译

# Feature

- **[2026-5-16]** 对进程进行DLL注入方式测试

  ![e22d7a1942a69228078be4ff25110db1](./assets/e22d7a1942a69228078be4ff25110db1.png)

- **[2025-11-28]** v3.1更新

  ![](./assets/uploadsimage-20251128173928644.png)

- **[2025-9-15]** v3.0更新

  `-method`：使用的注入方法

  - `rmtdll`：远程线程注入DLL
  - `refdll`：反射式注入DLL
  - `apcdll`：APC队列注入DLL
  - `net`：从网络加载DLL注入DLL
  - `rmtsc`：远程线程注入Shellcode
  - `apcsc`：APC队列注入Shellcode
  - `ctxsc`：上下文注入Shellcode
  - `rmtfie`：使用含有shellcode的文件进行远程线程注入
  - `apcfile`：使用含有shellcode的文件进行APC队列注入
  - `ctxfile`：使用含有shellcode的文件进行上下文注入

  `-proc`：注入进程的名字

  `-path`：dll的文件路径、dll的url（http开头）、base64后的shellcode、base64后的shellcode文件路径

  `- pid`：进程`PID`

  例如如下命令：使用`远程线程方法`向`x64dbg`进程注入路径为`"D:\Github\S-inject\Test Files\shellcode_x64.txt"`文件中base64后的shellcode

  ```
  S-Inject.exe -method rmtfile -args "D:\Github\S-inject\Test Files\shellcode_x64.txt" -proc x64dbg
  ```

# 免杀效果

远程shellcode注入等功能可免杀火绒，VNC无感，可注册表添加开机自启动

![image-20240216112653373](./assets/image-20240216112653373.png)

![image-20240216113029381](./assets/image-20240216113029381.png)

![image-20240216113432922](./assets/image-20240216113432922.png)

![image-20240216113917066](./assets/image-20240216113917066.png)
