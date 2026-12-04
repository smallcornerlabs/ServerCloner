# Server Cloner — Công cụ chuyển VPS Linux miễn phí

[English](README.md) · **Tiếng Việt**

**Trang chính thức** · <https://smallcornerlabs.com/vi/server-cloner>

**[Tải Server Cloner ZIP](https://github.com/left-official-1/ServerCloner/releases/latest/download/server-cloner-local.zip)**

Chuyển ứng dụng và dữ liệu từ VPS Linux cũ sang VPS hoặc máy chủ cloud mới do bạn quản trị. Server Cloner là công cụ mã nguồn mở theo giấy phép MIT của SmallCornerLabs. Ứng dụng chạy trên máy của bạn và hướng dẫn qua các bước kiểm tra SSH, đồng bộ hai lượt và chuyển lưu lượng.

Công cụ phù hợp khi VPS hết giá ưu đãi, phí gia hạn tăng hoặc bạn muốn đổi nhà cung cấp. Bạn có thể xem demo bằng dữ liệu mẫu trước khi kết nối máy chủ thật.

![Demo Server Cloner tiếng Việt với các bước cấu hình máy chủ, kiểm tra kết nối, chọn thư mục và chuyển sang máy mới](demo/server-cloner-vi.gif)

## Chọn cách chuyển VPS Linux

| Chế độ | Khi nào dùng | Cách chuyển |
| --- | --- | --- |
| **Cùng phiên bản Linux** | Hai máy cùng bản phân phối và phiên bản, ví dụ Ubuntu 22.04 → 22.04. | Dùng rsync để sao chép filesystem. Kiểm tra thư mục, ổ mount và cấu hình quyền truy cập SSH được chuyển sang máy đích. |
| **Nâng cấp trong cùng bản phân phối** | Máy đích dùng bản mới hơn được hỗ trợ, ví dụ Ubuntu 22.04 → 24.04. | Cài lại các gói được hỗ trợ qua apt, chép dữ liệu và cấu hình đã chọn, dùng dump và restore khi hệ quản trị cơ sở dữ liệu hỗ trợ. |

Chế độ nâng cấp dành cho Ubuntu và Debian. Kiểm tra kết quả Preflight cho hệ điều hành, dịch vụ, ổ mount và cơ sở dữ liệu trước khi chạy. Công cụ hiện hỗ trợ nâng cấp trong cùng bản phân phối và sao chép cùng phiên bản.

## Cài và chạy trên máy của bạn

1. Cài [Node.js 24 LTS](https://nodejs.org/en/download/) trở lên. Trên Windows và macOS, dùng bộ cài chính thức. Trên Linux, có thể cài [nvm](https://github.com/nvm-sh/nvm#installing-and-updating) rồi chạy `nvm install 24`. Mở terminal mới và chạy `node -v` cùng `npm -v` để kiểm tra.
2. Tải mã nguồn, cài dependency và khởi động ứng dụng.

   ```bash
   git clone https://github.com/left-official-1/ServerCloner.git
   cd ServerCloner
   npm ci
   npm start
   ```

3. Mở **http://127.0.0.1:3000/**. Giao diện mặc định là tiếng Anh. Chọn **VI** để chuyển sang tiếng Việt. Xem quy trình bằng dữ liệu mẫu tại **http://127.0.0.1:3000/?demo=1**.

Nếu muốn tải ZIP, [tải file từ bản phát hành](https://github.com/left-official-1/ServerCloner/releases/latest/download/server-cloner-local.zip), giải nén rồi chạy `npm ci` và `npm start` trong thư mục đã giải nén.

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
