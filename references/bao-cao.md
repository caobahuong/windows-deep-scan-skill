# Cấu trúc báo cáo HTML cuối cùng

Script đã sinh `report.html` tự động: liệt kê thô mọi phát hiện. Báo cáo cuối do trợ lý viết là bản
**đã phân loại**, dành cho người quản trị đọc và ra quyết định. Viết bằng tiếng Việt, một file HTML
tự chứa (CSS nội tuyến, không tải font/JS/ảnh từ ngoài, in được, hỗ trợ dark mode).
Lấy khối `<style>` của `report.html` làm nền để đồng bộ giao diện.

Lưu tại: `%USERPROFILE%\Documents\BaoCao-ATTT\<hostname>-quet-sau-<yyyy-mm-dd>.html`
(hoặc cạnh thư mục kết quả quét). **Không publish** lên artifact/web: báo cáo chứa điểm yếu của máy,
là thông tin nhạy cảm. Gửi file cho người dùng bằng SendUserFile; họ tự quyết chia sẻ.

## Các phần bắt buộc, theo thứ tự

1. **Tiêu đề và phạm vi:** hostname, hệ điều hành và build, vai trò (máy trạm/máy chủ), tài khoản quét,
   có quyền admin hay không, các khoảng giờ quét (lấy từ `actions.log`, giờ máy và múi giờ),
   câu "chỉ đọc theo kịch bản ir-windows".
2. **Kết luận** một trong ba, kèm một câu giải thích:
   - *Bị chiếm*: có cờ đỏ đã xác nhận.
   - *Nghi ngờ*: có dấu hiệu chưa phân loại được hoặc người dùng không nhận.
   - *Chưa thấy dấu hiệu*: mọi dấu hiệu đã phân loại là lành tính. Luôn thêm "chưa thể kết luận sạch hoàn toàn" nếu còn mục chưa kiểm.
3. **Ô số liệu:** số mối đe doạ đang hoạt động, số điểm yếu Cao / Trung bình / Thấp, số mục chưa kiểm.
4. **Việc nên làm theo thứ tự ưu tiên:** 5–8 dòng, mỗi dòng một hành động cụ thể. Ghi rõ "mọi việc là thay đổi, cần người quản trị duyệt".
5. **Điểm yếu chi tiết**, chia ba bảng Cao / Trung bình / Thấp-Thông tin. Cột: mã (C1, T1, L1), điểm yếu, bằng chứng (giá trị đọc được, đường dẫn, phiên bản, CVE kèm bản vá), khuyến nghị (kèm lệnh gợi ý và **cách hoàn tác** nếu là đổi cấu hình).
6. **Kiểm tra mã độc và bám trụ:** bảng mọi hạng mục đã kiểm với nhãn Sạch / Đã xử lý / Cần xác nhận / Đáng ngờ, kể cả mục sạch (người đọc cần thấy đã kiểm những gì).
7. **Cấu hình đã ổn:** danh sách ngắn những gì đúng chuẩn (RDP, SMB1, HVCI, LSA PPL…).
8. **Phần mềm và phiên bản:** bảng phần mềm có bề mặt tấn công lớn: phiên bản trên máy, tình trạng (Mới / Lỗi thời / Hết hỗ trợ / Chưa đối chiếu), bản mới nhất theo nguồn.
9. **Chưa kiểm được:** lấy từ `unchecked.json` cùng những gì trợ lý chưa làm (Full Scan, phiên bản chưa đối chiếu). Kèm **lệnh chỉ đọc** để người dùng chạy bằng admin, hoặc lệnh chạy lại script bằng admin.
10. **Nhật ký thao tác** theo mẫu mục 7 của `ir-windows`: STT, giờ thật, hạng mục, thao tác, loại (chỉ đọc/quét/thay đổi), kết quả. Ghi cả file trợ lý đã tạo trên máy.
11. **Nguồn tham khảo:** mọi URL dùng để kết luận phiên bản/CVE, dạng link. Ghi ngày tra cứu và lưu ý nguồn có thể mâu thuẫn.

## Quy tắc nội dung

- Không đưa vào báo cáo: mật khẩu, token, nội dung file cấu hình, nội dung script/payload, dòng lệnh chưa che, nội dung lịch sử lệnh, email/tên thật nếu không cần.
- Tách rõ **đã kiểm thấy** và **suy đoán**. Với suy đoán, ghi "nhiều khả năng", "cần xác nhận".
- Mỗi điểm yếu Cao phải có bằng chứng cụ thể (giá trị registry, phiên bản, đường dẫn) và nguồn nếu dựa vào CVE.
- Không viết "máy sạch" khi còn mục chưa kiểm.
- Mục người dùng đã xác nhận (ví dụ phần mềm điều khiển từ xa tự cài) ghi rõ "người dùng xác nhận tự cài ngày …".
