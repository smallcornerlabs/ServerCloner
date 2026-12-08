<p align="center"><img src="demo/smallcornerlabs-wordmark.png" alt="SmallCornerLabs" width="360"></p>

# Server Cloner — Công cụ chuyển VPS Linux miễn phí

[English](README.md) · **Tiếng Việt**

[![Latest release](https://img.shields.io/github/v/release/smallcornerlabs/ServerCloner)](https://github.com/smallcornerlabs/ServerCloner/releases/latest) [![MIT License](https://img.shields.io/badge/License-MIT-blue)](LICENSE) [![Unit tests](https://github.com/smallcornerlabs/ServerCloner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/smallcornerlabs/ServerCloner/actions/workflows/ci.yml)

Chuyển ứng dụng và dữ liệu Linux giữa các VPS hoặc máy chủ Cloud do bạn quản trị. Server Cloner miễn phí, chạy trên máy của bạn và hướng dẫn từ kiểm tra SSH đến đồng bộ hai lượt và chuyển lưu lượng.

**[Tải ZIP](https://github.com/smallcornerlabs/ServerCloner/releases/latest/download/server-cloner-local.zip)** · **[Bắt đầu nhanh](#bắt-đầu-nhanh)** · **[Thử demo](#thử-demo)** · **[Benchmark](#benchmark-ssh-và-preflight)**

**Trang chính thức** · <https://smallcornerlabs.com/vi/server-cloner>

## Có gì mới trong v1.3.0

- Chế độ nâng cấp chuyển thêm cấu hình cron, logrotate, Supervisor, fail2ban và UFW. Preflight nhắc kiểm tra các mục cần xử lý thủ công, gồm luật UFW có thể chặn SSH sau khi khởi động lại.
- Nếu mất kết nối, mở lại app để theo dõi tiến độ và nhật ký của job rsync còn chạy trên máy đích. Khi job hoàn tất, chạy lại Clone hoặc Cutover để hoàn thành các bước tiếp theo.
- Sau khi đổi DNS, kiểm tra bản ghi A và HTTPS ngay trong app. Với tên miền qua proxy CDN, HTTPS có thể xác nhận website đang phản hồi. Hãy kiểm tra riêng máy chủ gốc mới.

Xem [ghi chú phát hành đầy đủ](https://github.com/smallcornerlabs/ServerCloner/releases/tag/v1.3.0).

## Bắt đầu nhanh

1. Cài [Node.js 24 LTS trở lên](https://nodejs.org/en/download/). Trên Windows hoặc macOS, dùng bộ cài chính thức. Trên Linux, có thể dùng `nvm install 24` sau khi cài [nvm](https://github.com/nvm-sh/nvm#installing-and-updating).
2. [Tải ZIP và giải nén](https://github.com/smallcornerlabs/ServerCloner/releases/latest/download/server-cloner-local.zip), rồi mở terminal trong thư mục đã giải nén và chạy:

   ```bash
   npm ci
   npm start
   ```

3. Mở <http://127.0.0.1:3000/>. Giao diện mặc định là tiếng Anh. Chọn **VI** trên dashboard để chuyển sang tiếng Việt.

Nếu dùng Git, clone [repo](https://github.com/smallcornerlabs/ServerCloner) rồi chạy hai lệnh trên ở thư mục gốc.

## Thử demo

Sau khi khởi động ứng dụng, mở <http://127.0.0.1:3000/?demo=1>. Chế độ demo dùng dữ liệu mẫu để bạn xem quy trình trước khi kết nối máy chủ.

![Demo Server Cloner tiếng Việt với các bước cấu hình máy chủ, kiểm tra kết nối, chọn thư mục và chuyển sang máy mới](demo/server-cloner-vi.gif)

## Chọn cách chuyển VPS Linux

| Chế độ | Khi nào dùng | Cách chuyển |
| --- | --- | --- |
| **Cùng phiên bản Linux** | Hai máy cùng bản phân phối và phiên bản, ví dụ Ubuntu 22.04 → 22.04. | Dùng rsync để sao chép filesystem. Kiểm tra thư mục, ổ mount và cấu hình quyền truy cập SSH được chuyển sang máy đích. |
| **Nâng cấp trong cùng bản phân phối** | Máy đích dùng bản mới hơn được hỗ trợ, ví dụ Ubuntu 22.04 → 24.04. | Cài lại các gói được hỗ trợ qua apt, chép dữ liệu và cấu hình đã chọn, dùng dump và restore khi hệ quản trị cơ sở dữ liệu hỗ trợ. |

Chế độ nâng cấp dành cho Ubuntu và Debian. Kiểm tra kết quả Preflight cho hệ điều hành, dịch vụ, ổ mount và cơ sở dữ liệu trước khi chạy. Công cụ hiện hỗ trợ nâng cấp trong cùng bản phân phối và sao chép cùng phiên bản.

## Benchmark SSH và Preflight

Ngày 07/12/2026, đội SmallCornerLabs đo v1.2.0 trên cặp VPS thật gồm nguồn Ubuntu 22.04 và đích Ubuntu 24.04 ở MONA Cloud. Dashboard chạy local trên Mac với Node.js 24.

![Server Cloner chạy local, kiểm tra SSH tới hai VPS và đo luồng dữ liệu thử truyền trực tiếp từ máy nguồn tới máy đích](demo/ssh-preflight-benchmark-vi.png)

| Phép đo | Kết quả |
| --- | --- |
| Mở phiên SSH và chạy lệnh kiểm tra từ đích tới nguồn | 757–778 ms trong hai lượt thành công |
| Băng thông SSH với dữ liệu thử | 17,8–17,9 MiB/s, tối đa 64 MiB mỗi lượt đo |
| Kiểm tra kết nối | Hai lượt qua. Một lượt bị ngắt trước khi bắt tay SSH với nguồn. |
| Preflight ở chế độ Khác version | 52,6 giây. Qua kiểm tra tương thích và dung lượng. |

Phạm vi benchmark gồm SSH và Preflight. Dữ liệu đo là dữ liệu thử. Thời gian chuyển thực tế còn phụ thuộc vào tệp, package, cơ sở dữ liệu và bước kiểm tra dịch vụ. Xem [phương pháp và kết quả đầy đủ](https://smallcornerlabs.com/vi/blog/server-cloner-ssh-preflight-benchmark) và [số liệu từng lượt](benchmarks/ssh-preflight-2026-12-07.json).

## Các bước chuyển từ VPS cũ sang VPS mới

1. **Chuẩn bị hai máy.** Tạo bản sao lưu và thử khôi phục. Chọn máy đích có thể ghi đè. Chuẩn bị quyền SSH root hoặc sudo không mật khẩu trên cả hai máy và kiểm tra máy đích kết nối SSH được tới máy nguồn.
2. **Kiểm tra kết nối và chạy Preflight.** Lấy dấu vân tay SSH qua kênh tin cậy rồi đối chiếu với thông tin trong dashboard. Công cụ có thể xác thực SSH ở bước kiểm tra ban đầu trước khi bạn xác nhận dấu vân tay. Chỉ nhập thông tin đăng nhập cho máy bạn đã tin cậy.
3. **Chọn dữ liệu và chạy Clone.** Kiểm tra Docker volume, thư mục cơ sở dữ liệu và ổ mount bổ sung. Lượt sao chép đầu diễn ra khi máy nguồn vẫn phục vụ.
4. **Chạy Cutover trong khung bảo trì.** Lượt đồng bộ cuối có thể dừng dịch vụ và khởi động lại máy đích. Kiểm tra SSH, HTTPS, ứng dụng, truy vấn cơ sở dữ liệu và tác vụ nền trên máy mới trước khi đổi DNS.
5. **Đổi DNS khi máy đích đã qua kiểm tra.** Giữ máy cũ trong thời gian theo dõi. Trước khi trỏ DNS về máy cũ, kiểm tra dữ liệu nào đã được ghi trên máy mới. Tính năng rollback của app khởi động lại dịch vụ trên máy nguồn. Việc đối chiếu các thay đổi trên máy đích cần thực hiện riêng.

Xem thêm [checklist chuyển VPS và Cloud](https://smallcornerlabs.com/vi/blog/checklist-chuyen-server-vps-cloud) để chuẩn bị backup, xác minh dữ liệu và đổi DNS.

## Thông tin SSH được xử lý ở đâu?

- Dashboard chỉ lắng nghe tại `127.0.0.1`. Tiến trình trên máy bạn dùng thông tin nhập vào để xác thực với hai VPS. Ứng dụng local không yêu cầu tài khoản SmallCornerLabs hay sử dụng máy chủ trung gian của SmallCornerLabs để chuyển dữ liệu.
- Máy đích kéo dữ liệu trực tiếp từ máy nguồn qua SSH. Ứng dụng tạo quyền truy cập tạm và thực hiện bước dọn dẹp sau khi chuyển. Nếu thao tác bị gián đoạn, hãy kiểm tra cả hai máy để thu hồi quyền tạm còn sót lại.
- Nhật ký job nằm trên máy bạn, mặc định ở `~/.server-cloner/logs/`. Rà lại và che thông tin nhạy cảm trước khi gửi log. Các tệp bạn chọn sao chép có thể chứa tài khoản hệ thống, cấu hình SSH và bí mật của ứng dụng.

## Câu hỏi thường gặp

**Có chuyển được app chạy Docker không?** Kiểm tra Docker Compose đang lưu dữ liệu ở bind mount hay named volume. Sau khi chuyển, xác minh container, dữ liệu và tình trạng ứng dụng ở máy đích.

**Có giữ được IP cũ không?** Khả năng giữ IP phụ thuộc vào nhà cung cấp. Nếu IP thay đổi, cập nhật bản ghi DNS tương ứng sau khi đã kiểm tra máy mới.

**Có chuyển mà không gián đoạn không?** Lượt Clone đầu giảm lượng dữ liệu cần đồng bộ khi Cutover. Vẫn nên đặt lịch bảo trì cho bước dừng dịch vụ hoặc đồng bộ lượt cuối.

## Đóng góp

Chạy `npm test` để kiểm tra unit test và `npm run test:integration` để chạy integration test với Docker local. Khi báo lỗi, ghi phiên bản công cụ, hệ điều hành hai máy và gửi log đã che dữ liệu nhạy cảm.

Xem [hướng dẫn chạy Server Cloner local](https://smallcornerlabs.com/vi/blog/run-server-cloner-locally). Mã nguồn dùng [giấy phép MIT](LICENSE).

Gửi báo cáo bảo mật riêng tư theo [chính sách bảo mật](SECURITY.md).
