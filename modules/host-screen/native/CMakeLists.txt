cmake_minimum_required(VERSION 3.16)
project(dsh_hostscreen LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(UNIX AND NOT APPLE)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(X11 REQUIRED x11 xext xfixes)
  pkg_check_modules(ENC REQUIRED libavcodec libavutil libswscale x264 x265 vpx)

  add_executable(dsh-hostscreen
    src/common/main.cpp
    src/linux/x11_capture.cpp
    src/linux/encoders_linux.cpp
  )
  target_include_directories(dsh-hostscreen PRIVATE
    src/common
    src/linux
    ${X11_INCLUDE_DIRS}
    ${ENC_INCLUDE_DIRS}
  )
  target_link_libraries(dsh-hostscreen PRIVATE
    ${X11_LIBRARIES}
    ${ENC_LIBRARIES}
    dl
    pthread
  )

  enable_testing()
  add_executable(dsh_hostscreen_test
    tests/test_main.cpp
    src/linux/encoders_linux.cpp
  )
  target_include_directories(dsh_hostscreen_test PRIVATE
    src/common
    src/linux
    ${ENC_INCLUDE_DIRS}
  )
  target_link_libraries(dsh_hostscreen_test PRIVATE
    ${ENC_LIBRARIES}
    pthread
  )
  add_test(NAME dsh_hostscreen_unit COMMAND dsh_hostscreen_test)
elseif(WIN32)
  add_executable(dsh-hostscreen
    src/common/main.cpp
    src/windows/dxgi_capture.cpp
    src/windows/mf_encoder.cpp
  )
  target_include_directories(dsh-hostscreen PRIVATE src/common src/windows)
  target_link_libraries(dsh-hostscreen PRIVATE d3d11 dxgi mfplat mfuuid mfreadwrite strmiids ole32 ws2_32 user32)
endif()
